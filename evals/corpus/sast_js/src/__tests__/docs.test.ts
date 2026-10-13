import { exec } from "child_process";

afterAll((done) => {
  const tmp = process.env.TMPDIR;
  exec(`rm -rf ${tmp}/docs-test-*`, () => done());
});
