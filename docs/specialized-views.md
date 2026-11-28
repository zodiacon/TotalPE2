# Drivers, COM, RPC and WinRT

These views recover a program's higher-level structure from its code and data, even without symbols. Each is in the **PE** menu and in the Explorer tree when it applies to the file.

## Driver

![The Driver view of beep.sys](images/driver.png)

For kernel drivers, the Driver view shows the routines the entry point stores in the `DRIVER_OBJECT`: `DriverUnload`, `DriverStartIo`, `AddDevice`, and the dispatch routine of each `IRP_MJ_...` code. Below them are the **I/O control codes** the device control routine handles, decoded into device type, function, method and access.

Without symbols, the routines are named (`DispatchDeviceControl`...) and given prototypes such as `NTSTATUS DispatchDeviceControl(DEVICE_OBJECT *DeviceObject, IRP *Irp)`. The decompiler also knows these things:

- the kernel structures drivers use, such as `Irp->Tail.Overlay.CurrentStackLocation` and `IrpSp->Parameters.DeviceIoControl.IoControlCode`
- `MajorFunction` indexed by name: `MajorFunction[IRP_MJ_DEVICE_CONTROL]`
- the `CTL_CODE` of each control code the code compares against, as a comment

**File system minifilters**: the callbacks registered with `FltRegisterFilter` (from a constant `FLT_REGISTRATION` or one built on the stack). This covers the unload and instance callbacks, and the pre- and post-operation callbacks of each operation, typed as the filter manager calls them: `FLT_PREOP_CALLBACK_STATUS PreCreate(FLT_CALLBACK_DATA *Data, FLT_RELATED_OBJECTS *FltObjects, void **CompletionContext)`.

**KMDF drivers**: the framework version the driver binds to (`WDF_BIND_INFO`), and the callbacks it registers (`EvtDriverDeviceAdd`, `EvtIoDeviceControl`, `EvtDevicePrepareHardware`, `EvtInterruptIsr`...). They are found from the configuration structures it fills (`WDF_DRIVER_CONFIG`, `WDF_IO_QUEUE_CONFIG`, `WDF_PNPPOWER_EVENT_CALLBACKS`...), and named and typed, with the control codes each queue handles. Calls through the framework's function table look as they do in the source, `WdfDeviceCreate(&DeviceInit, &attributes, &device)`, using the prototypes of the WDK's KMDF functions.

## COM

![The COM view of msxml6.dll](images/com.png)

The COM view shows the **classes a server provides**:

- **DLL servers** (exporting `DllGetClassObject`): CLSIDs found in the code of `DllGetClassObject` and what it calls, and in class tables in the data (ATL's object map, WRL's creator map, DirectShow's templates)
- **EXE servers**: the CLSIDs passed to `CoRegisterClassObject`, including arrays registered in a loop
- Classes declared in the file's type library
- What this computer's registry knows about each class: its name and server

Below that are the **calls that use Windows GUIDs**, with the function each is in. These include classes the program creates (`CoCreateInstance` of `CLSID_FileOpenDialog` for `IID_IFileOpenDialog`), interfaces it requests (`QueryInterface`), and other GUIDs it passes (`FOLDERID_LocalAppData` to `SHGetKnownFolderPath`).

GUIDs from the file's type library are named for it (`CLSID_Molecule`, `IID_IMolecule`). Others are named after the class names in the registry. **Go to Type Library Declaration** in the context menu shows a class or call in the type library's IDL. **Show in COM View** goes the other way.

## RPC

![The RPC view of services.exe](images/rpc.png)

The RPC view lists the RPC interfaces the program **serves** and **calls**, found from MIDL's stubs in its data (`RPC_SERVER_INTERFACE` / `RPC_CLIENT_INTERFACE`). For each interface it shows these details:

- UUID, version, transfer syntax (NDR, NDR64) and static endpoints (`ncacn_np:\pipe\...`)
- A name from the symbols (`srvsvc___RpcServerInterface`), from Windows' known protocols (`samr`, `lsarpc`, `srvsvc`, `svcctl`...), or from its UUID

For a server, the procedures are listed by operation number, with these details:

- The procedure's name (for Windows' protocols, e.g. `ROpenSCManagerW`, `NetrShareEnum`)
- The routine that serves it (named `Rpc_A2C45F7C_Opnum3` when there are no symbols)
- Its parameters, decoded from the procedure's format string: `[in] wchar_t * (string), [in, out] struct *, [out] long *`, plus binding handles, context handles and `PRPC_ASYNC_STATE` for asynchronous procedures
- Its return type

In 64-bit code, the routines get these parameters as prototypes in the decompiler when the symbols have none.

## WinRT

![The WinRT view of Windows.Globalization.dll](images/winrt.png)

The WinRT view lists the Windows Runtime classes a DLL serves (exporting `DllGetActivationFactory`) or an EXE registers. Classes are found in WRL's creator map and in the registry (`WindowsRuntime\ActivatableClassId`: activation type, threading, trust level, server). WRL's functions for each class are named (`Calendar_CreateFactory`, `Calendar_GetRuntimeClassName`) and, in 64-bit code, given prototypes.

Below the classes are the **interfaces** of the selected class from the Windows metadata (`System32\WinMetadata`). These include its factory and static interfaces and its instance interfaces, with their IIDs, method declarations and vtable slots.

## .NET Types

For managed assemblies, **PE > .NET Types** lists the types and their members from the CLR metadata. The CLR directory shows the .NET header and metadata streams.
