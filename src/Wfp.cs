using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.AccessControl;

namespace KeyShotGuard
{
    // All pointer layouts below match fwpmtypes.h / fwptypes.h in the Windows SDK.
    internal sealed unsafe class Wfp : IDisposable
    {
        internal static readonly Guid GuardLayer = new Guid("9cf256d3-de7c-44fc-96cb-05e1b798204d");
        static readonly Guid AppId = new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971");
        static readonly Guid[] Layers = {
            new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82"), // AUTH_CONNECT_V4
            new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4"), // AUTH_CONNECT_V6
            new Guid("e1cd9fe7-f4b5-4273-96c0-592e487b8650"), // AUTH_RECV_ACCEPT_V4
            new Guid("a3b42c97-9f04-4672-b87e-cee9c483257f")  // AUTH_RECV_ACCEPT_V6
        };
        const uint NotFound = 0x80320007, Block = 0x1001, Persistent = 1, HardAction = 8, Disabled = 32, BlobType = 12;
        const string Library = "fwpuclnt.dll";
        static readonly byte[] Permissions = ReadablePolicy();
        static byte[] ReadablePolicy() {
            var descriptor = new RawSecurityDescriptor("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;AU)");
            var bytes = new byte[descriptor.BinaryLength];
            descriptor.GetBinaryForm(bytes,0);
            return bytes;
        }
        struct Display { public char* Name, Description; }
        struct Blob { public uint Size; public byte* Data; }
        struct Value { public uint Type; public IntPtr Data; }
        struct Condition { public Guid Field; public uint Match; public Value Value; }
        struct ActionType { public uint Type; public Guid Key; }
        struct SubLayer { public Guid Key; public Display Display; public uint Flags; public Guid* Provider; public Blob Data; public ushort Weight; }
        [StructLayout(LayoutKind.Explicit)]
        struct Context { [FieldOffset(0)] public ulong Raw; [FieldOffset(0)] public Guid Key; }
        struct Filter {
            public Guid Key; public Display Display; public uint Flags; public Guid* Provider; public Blob Data;
            public Guid Layer, SubLayer; public Value Weight; public uint Count; public Condition* Conditions;
            public ActionType Action; public Context Context; public IntPtr Reserved; public ulong Id; public Value Effective;
        }
        struct EnumTemplate {
            public Guid* Provider; public Guid Layer; public uint Type, Flags; public IntPtr Context;
            public uint Count; public Condition* Conditions; public uint Actions; public Guid* Callout;
        }
        [DllImport(Library)] static extern uint FwpmEngineOpen0(IntPtr server,uint auth,IntPtr identity,IntPtr session,out IntPtr engine);
        [DllImport(Library)] static extern uint FwpmEngineClose0(IntPtr engine);
        [DllImport(Library)] static extern uint FwpmTransactionBegin0(IntPtr engine,uint flags);
        [DllImport(Library)] static extern uint FwpmTransactionCommit0(IntPtr engine);
        [DllImport(Library)] static extern uint FwpmTransactionAbort0(IntPtr engine);
        [DllImport(Library)] static extern uint FwpmSubLayerAdd0(IntPtr engine,SubLayer* layer,IntPtr sd);
        [DllImport(Library)] static extern uint FwpmSubLayerGetByKey0(IntPtr engine,ref Guid key,out IntPtr data);
        [DllImport(Library)] static extern uint FwpmSubLayerDeleteByKey0(IntPtr engine,ref Guid key);
        [DllImport(Library)] static extern uint FwpmFilterAdd0(IntPtr engine,Filter* filter,IntPtr sd,out ulong id);
        [DllImport(Library)] static extern uint FwpmFilterDeleteByKey0(IntPtr engine,ref Guid key);
        [DllImport(Library)] static extern uint FwpmFilterGetByKey0(IntPtr engine,ref Guid key,out IntPtr filter);
        [DllImport(Library)] static extern uint FwpmFilterCreateEnumHandle0(IntPtr engine,EnumTemplate* template,out IntPtr handle);
        [DllImport(Library)] static extern uint FwpmFilterDestroyEnumHandle0(IntPtr engine,IntPtr handle);
        [DllImport(Library)] static extern uint FwpmFilterEnum0(IntPtr engine,IntPtr handle,uint max,out IntPtr entries,out uint count);
        [DllImport(Library,CharSet=CharSet.Unicode,ExactSpelling=true)]
        static extern uint FwpmGetAppIdFromFileName0(string name,out IntPtr blob);
        [DllImport(Library)] static extern void FwpmFreeMemory0(ref IntPtr memory);

        IntPtr engine;
        Guid subLayer;
        internal Wfp(Guid owner) {
            subLayer = owner;
            Check(FwpmEngineOpen0(IntPtr.Zero,10,IntPtr.Zero,IntPtr.Zero,out engine));
        }
        public void Dispose() { if (engine != IntPtr.Zero) { FwpmEngineClose0(engine); engine = IntPtr.Zero; } }
        static void Check(uint code) {
            if (code != 0) throw new Win32Exception(unchecked((int)code),"WFP 0x" + code.ToString("X8") + " · " + new Win32Exception(unchecked((int)code)).Message);
        }
        bool Exists() {
            IntPtr pointer;
            uint code = FwpmSubLayerGetByKey0(engine,ref subLayer,out pointer);
            if (code == NotFound) return false;
            Check(code);
            FwpmFreeMemory0(ref pointer);
            return true;
        }
        void AddSubLayer() {
            fixed (char* name = "KeyShot Network Guard")
            fixed (byte* descriptor = Permissions) {
                var layer = new SubLayer { Key=subLayer, Display=new Display { Name=name }, Flags=Persistent, Weight=0x8000 };
                Check(FwpmSubLayerAdd0(engine,&layer,(IntPtr)descriptor));
            }
        }
        static byte[] Bytes(Blob* blob) {
            if (blob == null || blob->Data == null || blob->Size == 0 || blob->Size > 131072)
                throw new InvalidDataException("Invalid WFP application ID.");
            var bytes = new byte[blob->Size];
            Marshal.Copy((IntPtr)blob->Data,bytes,0,bytes.Length);
            return bytes;
        }
        static byte[] ApplicationId(string path) {
            IntPtr pointer;
            Check(FwpmGetAppIdFromFileName0(path,out pointer));
            try { return Bytes((Blob*)pointer); }
            finally { FwpmFreeMemory0(ref pointer); }
        }
        Guid FilterKey(Guid layer,byte[] app) {
            using (var sha = SHA256.Create()) {
                return new Guid(sha.ComputeHash(subLayer.ToByteArray().Concat(layer.ToByteArray()).Concat(app).ToArray()).Take(16).ToArray());
            }
        }
        // Enumerate inside the transaction, including disabled entries and past installations.
        Dictionary<Guid,bool> Owned() {
            var owned = new Dictionary<Guid,bool>();
            foreach (var layer in Layers) {
                var template = new EnumTemplate { Layer=layer, Flags=0x10, Actions=UInt32.MaxValue, Type=1 };
                IntPtr handle;
                Check(FwpmFilterCreateEnumHandle0(engine,&template,out handle));
                try {
                    uint count;
                    do {
                        IntPtr entries;
                        Check(FwpmFilterEnum0(engine,handle,256,out entries,out count));
                        try {
                            for (int i=0;i<count;i++) {
                                Filter* filter = ((Filter**)entries)[i];
                                if (filter->SubLayer != subLayer || filter->Count != 1) continue;
                                Condition c = filter->Conditions[0];
                                if (c.Field != AppId || c.Value.Type != BlobType) continue;
                                if (filter->Key != FilterKey(layer,Bytes((Blob*)c.Value.Data))) continue;
                                owned.Add(filter->Key,c.Match == 0 && filter->Action.Type == Block &&
                                    (filter->Flags & (Persistent | HardAction | Disabled)) == (Persistent | HardAction));
                            }
                        } finally { if (entries != IntPtr.Zero) FwpmFreeMemory0(ref entries); }
                    } while (count == 256);
                } finally { FwpmFilterDestroyEnumHandle0(engine,handle); }
            }
            return owned;
        }
        internal sealed class Status { internal bool HasLayer; internal int Verified, Expected; }
        internal Status Inspect(string[] paths) {
            var status = new Status { Expected=paths.Length * Layers.Length };
            status.HasLayer = Exists();
            if (!status.HasLayer) return status;
            foreach (var path in paths) {
                var app = ApplicationId(path);
                foreach (var layer in Layers) {
                    Guid key = FilterKey(layer,app);
                    IntPtr data;
                    uint code = FwpmFilterGetByKey0(engine,ref key,out data);
                    if (code == 0x80320003) continue; // FWP_E_FILTER_NOT_FOUND
                    Check(code);
                    try {
                        Filter* filter = (Filter*)data;
                        if (filter->Layer != layer || filter->SubLayer != subLayer || filter->Count != 1 ||
                            filter->Action.Type != Block || (filter->Flags & (Persistent | HardAction | Disabled)) != (Persistent | HardAction)) continue;
                        Condition c = filter->Conditions[0];
                        if (c.Match == 0 && c.Field == AppId && c.Value.Type == BlobType &&
                            app.SequenceEqual(Bytes((Blob*)c.Value.Data))) status.Verified++;
                    } finally { FwpmFreeMemory0(ref data); }
                }
            }
            return status;
        }
        internal void Set(bool enabled,string[] paths) {
            if (enabled && paths.Length == 0) throw new FileNotFoundException("keyshot.exe");
            Check(FwpmTransactionBegin0(engine,0));
            try {
                bool exists = Exists();
                var owned = exists ? Owned() : new Dictionary<Guid,bool>();
                if (enabled) {
                    if (!exists) AddSubLayer();
                    foreach (var path in paths) {
                        var app = ApplicationId(path);
                        foreach (var layer in Layers) {
                            Guid key = FilterKey(layer,app);
                            bool valid;
                            if (owned.TryGetValue(key,out valid)) {
                                if (valid) continue;
                                Check(FwpmFilterDeleteByKey0(engine,ref key));
                            }
                            AddFilter(layer,key,app,Path.GetFileName(path));
                        }
                    }
                } else if (exists) {
                    foreach (var entry in owned.Keys) { var key = entry; Check(FwpmFilterDeleteByKey0(engine,ref key)); }
                    Check(FwpmSubLayerDeleteByKey0(engine,ref subLayer));
                }
                Check(FwpmTransactionCommit0(engine));
            } catch { FwpmTransactionAbort0(engine); throw; }
        }
        void AddFilter(Guid layer,Guid key,byte[] app,string name) {
            fixed (byte* bytes = app)
            fixed (byte* descriptor = Permissions)
            fixed (char* text = "KeyShot Network Guard / " + name) {
                var blob = new Blob { Size=(uint)app.Length, Data=bytes };
                var condition = new Condition { Field=AppId, Value=new Value { Type=BlobType, Data=(IntPtr)(&blob) } };
                var filter = new Filter { Key=key, Layer=layer, SubLayer=subLayer, Display=new Display { Name=text },
                    Count=1, Conditions=&condition, Action=new ActionType { Type=Block }, Flags=Persistent | HardAction };
                ulong id;
                Check(FwpmFilterAdd0(engine,&filter,(IntPtr)descriptor,out id));
            }
        }
    }
}
