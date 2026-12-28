import { rm } from "node:fs/promises";

for (const path of ["docs/site/dist", "extension/out", "extension/media", "extension/resources/icon.png", "extension/LICENSE", "release"]) {
  await rm(path, { recursive: true, force: true });
}
console.log("Generated documentation and extension artifacts removed");
