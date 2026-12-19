import { esc, trend, severity, list } from "../xtraploit/web/ui.js";
import assert from "node:assert/strict";
assert.equal(esc("<a>"), "&lt;a&gt;");
assert(!severity([]).includes("NaN"));
assert(trend([{ at: new Date().toISOString() }]).includes("1 jobs"));
assert(list([], () => 0).includes("No records"));
