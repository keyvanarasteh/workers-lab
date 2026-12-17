import assert from "node:assert/strict";
import * as sentinelModule from "./module";

assert.ok(sentinelModule !== undefined);

const states = ["open", "acknowledged", "resolved"];
assert.equal(states.length, 3);
assert.ok(states.includes("open"));
