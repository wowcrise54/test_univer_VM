import console from "node:console";
import fs from "node:fs";
import path from "node:path";
import ts from "typescript";

const files = fs.readdirSync("src", { recursive: true })
  .map((file) => file.split(path.sep).join("/"))
  .filter((file) => !file.startsWith("test/") && /\.[jt]sx?$/.test(file));
const modules = new Set(files);
const graph = new Map();
const errors = [];

for (const file of files) {
  const edges = new Set();
  graph.set(file, edges);
  const source = ts.createSourceFile(file, fs.readFileSync("src/" + file, "utf8"), ts.ScriptTarget.Latest);
  function visit(node) {
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) &&
        !node.isTypeOnly && node.moduleSpecifier?.text?.startsWith(".")) {
      const target = path.posix.join(path.posix.dirname(file), node.moduleSpecifier.text);
      if (target === "panels.jsx") errors.push(`${file} imports the compatibility facade`);
      if (/^(shared|api)\//.test(file) && /^(features|pages|app)\//.test(target)) {
        errors.push(`${file} depends on ${target}`);
      }
      if (modules.has(target)) edges.add(target);
    }
    if (ts.isCallExpression(node) &&
        ["fetch", "window.fetch", "globalThis.fetch"].includes(node.expression.getText(source)) &&
        !["api/client.js", "diagnostics.js"].includes(file)) {
      errors.push(`${file} bypasses the shared API client`);
    }
    ts.forEachChild(node, visit);
  }
  visit(source);
}

const done = new Set();
const visiting = new Set();
function check(file) {
  if (done.has(file)) return;
  if (visiting.has(file)) {
    const chain = Array.from(visiting);
    errors.push([...chain.slice(chain.indexOf(file)), file].join(" -> "));
    return;
  }
  visiting.add(file);
  for (const target of graph.get(file)) check(target);
  visiting.delete(file);
  done.add(file);
}
for (const file of files) check(file);
if (errors.length) throw new Error(errors.join("\n"));
console.log(`Checked ${files.length} frontend modules`);
