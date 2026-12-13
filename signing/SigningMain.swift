import Foundation
import XKit
import Dependencies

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
            emit("self_test_passed")
            return
        }
        prepareDependencies {
            $0.keyValueStorage = MemoryKeyValueStorage()
        }
        do {
            guard let line = readLine(), line.utf8.count <= 16384 else { throw SigningFailure.invalidInput }
            let request = try JSONDecoder().decode(SigningRequest.self, from: Data(line.utf8))
            guard !request.appleID.isEmpty, !request.password.isEmpty,
                  request.udid.range(of: "^[0-9a-fA-F-]{24,40}$", options: .regularExpression) != nil,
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
            } else {
                throw SigningFailure.teamSelectionRequired
            }
            let context = SigningContext(
                auth: .xcode(.init(loginToken: token, teamID: team.id)),
                targetDevice: .init(udid: request.udid, name: request.deviceName))
            emit("provisioning")
            let signer = AutoSigner(context: context, confirmRevocation: { _ in false })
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
