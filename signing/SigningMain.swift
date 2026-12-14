import Foundation
import XKit
import DeveloperAPI
import Dependencies

struct WebSigningInfoManager: SigningInfoManager {
    func info(forIdentityID identityID: String) throws -> SigningInfo? {
        emit("identity_load", ["identity": identityID])
        guard let reply = readLine() else { fatalError("Identity storage unavailable") }
        if reply == "missing" { return nil }
        guard let data = Data(base64Encoded: reply), let info = try? PropertyListDecoder().decode(SigningInfo.self, from: data) else { fatalError("Identity storage unavailable") }
        return info
    }
    func setInfo(_ info: SigningInfo?, forIdentityID identityID: String) throws {
        guard let info, let data = try? PropertyListEncoder().encode(info) else { fatalError("Invalid signing identity") }
        emit("identity_save", ["identity": identityID, "data": data.base64EncodedString()])
        guard readLine() == "saved" else { fatalError("Identity storage unavailable") }
    }
}

// Private, single-job subprocess protocol. No network listener.
// The parent must validate/extract the IPA into a private job directory.
struct SigningRequest: Decodable {
    let appleID: String
    let password: String
    let udid: String
    let deviceName: String
    let appPath: String
    let teamID: String?
}

enum SigningFailure: Error {
    case invalidInput, noFreeTeam, teamSelectionRequired
}

func emit(_ event: String, _ fields: [String: String] = [:]) {
    var value = fields
    value["event"] = event
    if let data = try? JSONSerialization.data(withJSONObject: value) {
        FileHandle.standardOutput.write(Data("XTOOL_WEB ".utf8) + data + Data([10]))
    }
}

func validUDID(_ value: String) -> Bool {
    value.range(of: #"^(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{16}|[0-9a-fA-F]{40})\z"#, options: .regularExpression) != nil
}

// Mirror XTool's DSDevicesListCommand. Only labels and indices leave the signer.
func choosePhone(_ context: SigningContext, name: String) async throws -> SigningContext.TargetDevice {
    let client = context.developerAPIClient
    var phones: [SigningContext.TargetDevice] = []
    var unavailable = false
    emit("finding_devices")
    do {
        let devices = try await DeveloperAPIPages(\.links.next) {
            try await client.devicesGetCollection().ok.body.json
        }.map(\.data).reduce(into: [], +=)
        for device in devices {
            guard let a = device.attributes, let id = a.udid, validUDID(id),
                  (a.status?.value1?.rawValue ?? a.status?.value2) != "DISABLED",
                  (a.deviceClass?.value1?.rawValue ?? a.deviceClass?.value2) == "IPHONE" ||
                    (a.deviceClass == nil && (a.platform?.value1?.rawValue ?? a.platform?.value2) == "IOS")
            else { continue }
            let label = [a.name, a.model].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ")
            phones.append(.init(udid: id, name: label.isEmpty ? "iPhone" : String(label.prefix(80))))
        }
    } catch {
        unavailable = true
    }
    let labels = phones.map { "\($0.name) · ••••\($0.udid.suffix(4))" }
    let data = try JSONEncoder().encode(labels)
    emit("device_required", ["labels": String(decoding: data, as: UTF8.self), "lookup": unavailable ? "failed" : "ok"])
    guard let reply = readLine() else { throw SigningFailure.invalidInput }
    if reply.hasPrefix("index:"), let index = Int(reply.dropFirst(6)), phones.indices.contains(index) {
        return phones[index]
    }
    guard validUDID(reply) else { throw SigningFailure.invalidInput }
    return .init(udid: reply, name: name)
}

final class WebTwoFactor: TwoFactorAuthDelegate {
    func fetchCode() async -> String? {
        emit("two_factor_required")
        guard let code = readLine(), code.count == 6,
              code.utf8.allSatisfy({ (48...57).contains($0) }) else { return nil }
        return code
    }
}

@main
enum XToolWebSigningMain {
    static func main() async throws {
        if CommandLine.arguments == ["xtool", "--web-self-test"] ||
            CommandLine.arguments.dropFirst().elementsEqual(["--web-self-test"]) {
            guard validUDID("00008110-123456789ABCDEF0"), validUDID(String(repeating: "a", count: 40)),
                  !validUDID("index:0") else { throw SigningFailure.invalidInput }
            emit("self_test_passed")
            return
        }
        prepareDependencies {
            $0.keyValueStorage = MemoryKeyValueStorage()
            $0.signingInfoManager = WebSigningInfoManager()
        }
        do {
            guard let line = readLine(), line.utf8.count <= 16384 else { throw SigningFailure.invalidInput }
            let request = try JSONDecoder().decode(SigningRequest.self, from: Data(line.utf8))
            guard !request.appleID.isEmpty, !request.password.isEmpty,
                  request.udid.isEmpty || validUDID(request.udid),
                  !request.deviceName.isEmpty else { throw SigningFailure.invalidInput }
            let app = URL(fileURLWithPath: request.appPath).standardizedFileURL
            guard app.pathExtension == "app",
                  FileManager.default.fileExists(atPath: app.appendingPathComponent("Info.plist").path) else {
                throw SigningFailure.invalidInput
            }
            emit("authenticating")
            let delegate = WebTwoFactor()
            let token = try await DeveloperServicesLoginManager().logIn(
                withUsername: request.appleID, password: request.password, twoFactorDelegate: delegate)
            emit("authenticated")
            let teams = try await DeveloperServicesClient(loginToken: token)
                .send(DeveloperServicesListTeamsRequest()).filter { $0.isFree }
            guard !teams.isEmpty else { throw SigningFailure.noFreeTeam }
            let team: DeveloperServicesTeam
            if let id = request.teamID, let selected = teams.first(where: { $0.id.rawValue == id }) {
                team = selected
            } else if request.teamID == nil && teams.count == 1 {
                team = teams[0]
            } else if request.teamID == nil {
                emit("team_required", ["ids": teams.map { $0.id.rawValue }.joined(separator: ",")])
                guard let choice = readLine(), let selected = teams.first(where: { $0.id.rawValue == choice })
                    else { throw SigningFailure.teamSelectionRequired }
                team = selected
            } else {
                throw SigningFailure.teamSelectionRequired
            }
            let base = SigningContext(auth: .xcode(.init(loginToken: token, teamID: team.id)))
            let target: SigningContext.TargetDevice
            if request.udid.isEmpty {
                target = try await choosePhone(base, name: request.deviceName)
            } else {
                target = .init(udid: request.udid, name: request.deviceName)
            }
            let context = SigningContext(auth: base.auth, targetDevice: target)
            emit("provisioning")
            let signer = AutoSigner(context: context, confirmRevocation: { _ in
                emit("revocation_blocked")
                return false
            })
            let bundle = try await signer.sign(app: app, status: { @Sendable _ in }, progress: { _ in },
                didProvision: { @Sendable in emit("provisioned") })
            emit("signed", ["bundleID": bundle])
        } catch {
            // Do not serialize upstream errors: they can contain sensitive account data.
            emit("failed", ["reason": "Authentication, provisioning or signing failed"])
            throw SigningFailure.invalidInput
        }
    }
}
