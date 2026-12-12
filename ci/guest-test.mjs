// Runs the cross-compiled tests (argv[2]/detector.test, landrun beside it) on
// unkernel: Linux 7.3 with Landlock ABI 11 as a wasm VM, for hosts whose
// kernel is older. The guest exit code is the result.
import { createKernel, directBackend, fetchDistro, nodeFs } from 'unkernel';

const vm = await createKernel({
  distro: await fetchDistro('debian'), memoryMiB: 1024, net: directBackend(),
});
// run runs script under sh as user (the image's default when undefined).
async function run(user, script) {
  const { stdout, stderr, exitCode, signal } =
    await vm.exec('sh', ['-ec', script], { user });
  process.stdout.write(stdout);
  process.stderr.write(stderr);
  return !signal && exitCode === 0;
}
try {
  await vm.mount('/work', nodeFs(process.argv[2]), { readOnly: true });
  // The e2e tests use git and python3. The mount is not executable, so the
  // binaries run from /tmp.
  const ok = await run('root', `
    apt-get -qq update
    apt-get -qq install -y --no-install-recommends git python3 >/dev/null
  `) && await run(undefined, `
    cp /work/detector.test /work/landrun /tmp/
    export PATH=/tmp:$PATH
    exec /tmp/detector.test -test.v -test.count=1 -test.timeout=8m
  `);
  process.exitCode = ok ? 0 : 1;
} finally {
  vm.stop();
}
