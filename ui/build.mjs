// The panel is one self-contained HTML file. This replaces the Vite/React build:
// the old console in src/ was unreachable (the engine never routed to it) and
// shipped 157 KB of dead JS into the binary.
import { rm, mkdir, copyFile } from "node:fs/promises";

const out = "../crates/sv-control/ui-dist";
await rm(out, { recursive: true, force: true });
await mkdir(out, { recursive: true });
await copyFile("public/policy.html", `${out}/policy.html`);
console.log("ui: policy.html -> crates/sv-control/ui-dist/policy.html");
