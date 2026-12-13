import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
const source = fs.readFileSync("studio/studio.js", "utf8");
function setup() {
  const elements = new Map();
  const document = {
    getElementById(id) {
      if (!elements.has(id))
        elements.set(id, {
          value: 0,
          disabled: true,
          hidden: true,
          children: [],
          append() {},
          replaceChildren() {},
          setAttribute() {},
        });
      return elements.get(id);
    },
    createElement() {
      return { append() {}, prepend() {}, setAttribute() {} };
    },
  };
  const context = vm.createContext({
    document,
    Blob,
    setTimeout() {},
    fetch: async () => ({ ok: false, status: 503, json: async () => ({}) }),
  });
  vm.runInContext(source, context);
  return { context, elements };
}
test("unconfigured service rejects credential submission", async () => {
  const { elements } = setup();
  await elements.get("start").onsubmit({ preventDefault() {} });
  assert.equal(elements.get("fields")?.disabled ?? true, true);
});
test("2FA stage reveals verification controls", () => {
  const { context, elements } = setup();
  vm.runInContext('render({stage:"two_factor_required",done:false})', context);
  assert.equal(elements.get("verify").hidden, false);
  assert.equal(elements.get("progress").value, 2);
});
test("completed signing enables authenticated delivery", () => {
  const { context, elements } = setup();
  vm.runInContext('render({stage:"complete",done:true})', context);
  assert.equal(elements.get("links").disabled, false);
  assert.equal(elements.get("cancel").disabled, true);
  assert.equal(elements.get("progress").value, 9);
});
test("device helper accepts one UDID and ignores credentials", () => {
  const { context, elements } = setup();
  const example = "00008110-123456789ABCDEF0";
  context.fillDevice("UDID: " + example + "\nPassword: fixture");
  assert.equal(elements.get("udid").value, example);
  assert.equal(elements.get("password"), undefined);
  assert.throws(() => context.fillDevice("serial: 12345678"));
  assert.throws(() => context.fillDevice(example + " " + "a".repeat(40)));
});
