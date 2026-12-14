package vminit

// sysFinitModule is finit_module(2) on ARM64, missing from package syscall.
const sysFinitModule = 273

const workerAuditArch = 0xc00000b7

var workerForkCalls = []uint32{}
