import ObjC from "frida-objc-bridge";

if (!ObjC.available) throw new Error("no ObjC runtime");

function log(...args: any[]) {
    send({ t: "log", line: args.join(" ") });
}

// --- PTY so you can talk to the new port from outside ---
const F = (n: string) => new NativeFunction(Module.getGlobalExportByName(n), 'int', ['int']);
const posix_openpt = F('posix_openpt'), grantpt = F('grantpt'), unlockpt = F('unlockpt');
const ptsname = new NativeFunction(Module.getGlobalExportByName('ptsname'),'pointer',['int']);
const O_RDWR = 2, O_NOCTTY = 0x20000;

function makePtyHandle() {
  const m = posix_openpt(O_RDWR | O_NOCTTY);
  if (m < 0) throw new Error("posix_openpt failed");
  grantpt(m); unlockpt(m);
  log("[vz] new console PTY slave:", ptsname(m).readCString());
  return ObjC.classes.NSFileHandle.alloc()
           .initWithFileDescriptor_closeOnDealloc_(m, 0);
}

function addSerialConsole(config: any) {
  const fh = makePtyHandle();
  const att = ObjC.classes.VZFileHandleSerialPortAttachment.alloc()
                .initWithFileHandleForReading_fileHandleForWriting_(fh, fh);
  const port = ObjC.classes.VZVirtioConsoleDeviceSerialPortConfiguration.alloc().init();
  port.setAttachment_(att);

  const arr = ObjC.classes.NSMutableArray.arrayWithArray_(null);
  arr.addObject_(port);
  config.setSerialPorts_(arr);
  log("[vz] serialPorts now:", config.serialPorts().count());
}

const VM = ObjC.classes.VZVirtualMachine;
Interceptor.attach(VM['- initWithConfiguration:queue:'].implementation, {
  onEnter(args) {
    // args[2] = VZVirtualMachineConfiguration
    try { addSerialConsole(new ObjC.Object(args[2])); }
    catch (e) { log("[vz] mutate failed:", e); }
  }
});
log("[vz] hooked VZVirtualMachine init");
