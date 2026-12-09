'use strict';
// Runs ArchLens over a checkout and writes its model, plus the description of
// each logic rule, as one JSON file. Called by app/scanners/architecture.
//
//   node runner.js <archlens dir> <checkout dir> <out.json>
//
// Uses ArchLens's analyzer the way its own GitHub scan does: a folder that is
// one project is analysed as a service, anything else as a system of the
// projects below it. The ArchLens version is pinned in the Dockerfile.
const fs = require('fs');
const path = require('path');

const [archlensDir, repoDir, outFile] = process.argv.slice(2);
if (!archlensDir || !repoDir || !outFile) {
  process.stderr.write('usage: node runner.js <archlens dir> <checkout dir> <out.json>\n');
  process.exit(2);
}

const analyzer = require(path.join(archlensDir, 'src', 'analyzer'));
const { isProjectDir } = require(path.join(archlensDir, 'src', 'analyzer', 'walk'));
let rules = {};
try { rules = require(path.join(archlensDir, 'src', 'report', 'rules.js')); } catch (e) { rules = {}; }

const name = path.basename(repoDir);
const model = isProjectDir(repoDir) ? analyzer.analyze(repoDir) : analyzer.analyzeParent(repoDir, { name });
model.rules = rules;
fs.writeFileSync(outFile, JSON.stringify(model));
