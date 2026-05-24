import ObjC from "frida-objc-bridge";

if (!ObjC.available) throw new Error("no ObjC runtime");

function log(...args: any[]) {
  send({ t: "log", line: args.join(" ") });
}

// --- kernel command line rewriting -----------------------------------

// Replace (or append) `key=value` in the VM's kernel command line.
// Pass value=null to delete the key. Returns true if applied.
function setKernelArg(
  config: any,
  key: string,
  value: string,
  append: boolean = false,
) {
  const bl = config.bootLoader(); // VZ*BootLoader or nil
  if (bl === null) {
    log("[vz] no bootLoader set");
    return false;
  }

  if (!bl.isKindOfClass_(ObjC.classes.VZLinuxBootLoader)) {
    // EFI boot (VZEFIBootLoader) has no commandLine — args live in
    // the guest's bootloader/disk, so there's nothing to rewrite here.
    log(`[vz] bootLoader is ${bl.$className}, no commandLine`);
    return false;
  }

  const cur = bl.commandLine();
  const cmd = cur ? cur.toString() : "";
  log(`[vz] old cmdline: "${cmd}"`);

  let next;
  if (append) {
    next = `${cur} ${key}=${value}`;
  } else {
    const re = new RegExp(`(^|\\s)${key}=\\S+`);
    if (re.test(cmd)) {
      next =
        value === null
          ? cmd.replace(re, "").replace(/\s+/g, " ").trim()
          : cmd.replace(re, `$1${key}=${value}`);
    } else if (value === null) {
      return false; // nothing to remove
    } else {
      next = cmd.length ? `${cmd} ${key}=${value}` : `${key}=${value}`;
    }
  }

  bl.setCommandLine_(next);
  log(`[vz] new cmdline: "${next}"`);
  return true;
}

// --- PTY so you can talk to the new port from outside ---
const F = (n: string) =>
  new NativeFunction(Module.getGlobalExportByName(n), "int", ["int"]);
const posix_openpt = F("posix_openpt"),
  grantpt = F("grantpt"),
  unlockpt = F("unlockpt");
const ptsname = new NativeFunction(
  Module.getGlobalExportByName("ptsname"),
  "pointer",
  ["int"],
);
const O_RDWR = 2,
  O_NOCTTY = 0x20000;

function makePtyHandle(dev: string) {
  const m = posix_openpt(O_RDWR | O_NOCTTY);
  if (m < 0) throw new Error("posix_openpt failed");
  grantpt(m);
  unlockpt(m);
  log(`[vz] new console PTY slave ${dev}:`, ptsname(m).readCString());
  return ObjC.classes.NSFileHandle.alloc().initWithFileDescriptor_closeOnDealloc_(
    m,
    0,
  );
}

function addSerialConsole(config: any, dev: string) {
  const fh = makePtyHandle(dev);
  const att =
    ObjC.classes.VZFileHandleSerialPortAttachment.alloc().initWithFileHandleForReading_fileHandleForWriting_(
      fh,
      fh,
    );
  const port =
    ObjC.classes.VZVirtioConsoleDeviceSerialPortConfiguration.alloc().init();
  port.setAttachment_(att);

  const arr = ObjC.classes.NSMutableArray.arrayWithArray_(config.serialPorts());
  arr.addObject_(port);
  config.setSerialPorts_(arr);
  log("[vz] serialPorts now:", config.serialPorts().count());
}

const VM = ObjC.classes.VZVirtualMachine;
Interceptor.attach(VM["- initWithConfiguration:queue:"].implementation, {
  onEnter(args) {
    // args[2] = VZVirtualMachineConfiguration
    try {
      const config = new ObjC.Object(args[2]);
      // clear all existing serial port configurations
      config.setSerialPorts_(
       ObjC.classes.NSMutableArray.arrayWithArray_(null)
      );
      addSerialConsole(config, "hvc0");
      addSerialConsole(config, "hvc1");
      //setKernelArg(config, "init", "/init_strace");
      setKernelArg(config, "console", "hvc1", true);
    } catch (e) {
      log("[vz] mutate failed:", e);
    }
  },
});
log("[vz] hooked VZVirtualMachine init");
