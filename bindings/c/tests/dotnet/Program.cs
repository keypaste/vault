using System;
using System.IO;
using System.Runtime.InteropServices;
using static System.Runtime.InteropServices.CallingConvention;

static class Probe
{
    const string Library = "vault_ffi";
    const int Ok = 0, Locked = 2, Stale = 3, Small = 6, Auth = 7, Dirty = 11, Busy = 12, Journal = 13;
    const int PinSize = 64, ScopeSize = 112, SelectionSize = 96;

    static void Main(string[] args)
    {
        if (args.Length is < 1 or > 2)
            throw new ArgumentException("Expected a private fixture directory and optional absolute library path.");
        if (args.Length == 2)
        {
            Require(Path.IsPathFullyQualified(args[1]), "Expected an absolute library path.");
            var library = NativeLibrary.Load(args[1]);
            NativeLibrary.SetDllImportResolver(typeof(Probe).Assembly,
                (name, _, _) => name == Library ? library : IntPtr.Zero);
        }

        Require(vlt_abi_version() == 1, "Unexpected ABI version.");
        byte[] path = System.Text.Encoding.UTF8.GetBytes(Path.GetFullPath(Path.Combine(args[0], "store")));
        byte[] scope = File.ReadAllBytes(Path.Combine(args[0], "scope.bin"));
        Require(scope.Length == ScopeSize, "Invalid fixture scope length.");
        string journal = Path.Combine(args[0], "journal.bin");

        ReadOnlySpan<byte> password = "synthetic password"u8;
        Open(path, scope, "wrong"u8, Auth);
        ulong handle = Open(path, scope, password, Ok);
        var selection = new byte[SelectionSize];
        var draft = new byte[SelectionSize];
        var pin = new byte[PinSize];
        ReadOnlySpan<byte> original = [65, 0, 66, 255];
        ReadOnlySpan<byte> replacement = [0, 255, 67, 0, 68];
        try
        {
            byte[] term = "Demo login"u8.ToArray();
            byte[] label = "Password"u8.ToArray();
            Status(vlt_find(handle, term, (uint)term.Length, label, (uint)label.Length, selection), Ok, "find");
            Read(handle, selection, Small, 3, original);
            Read(handle, selection, Ok, original.Length, original);

            byte[] edit = replacement.ToArray();
            Status(vlt_edit(handle, selection, edit, (uint)edit.Length, draft), Ok, "edit");
            CheckCleared(edit, "edit input");

            bool called = false;
            Status(vlt_save(handle, (_, _, _) => { called = true; return 1; }, 0, pin), Journal, "cancel save");
            Require(called, "The refusing journal callback did not run.");
            Read(handle, draft, Dirty, replacement.Length);

            Status(vlt_save(handle, Retain, 0, pin), Ok, "retry save");
            Read(handle, selection, Stale, original.Length);
        }
        finally
        {
            Status(vlt_lock(handle), Ok, "lock");
        }
        Read(handle, draft, Locked, replacement.Length);
        Open(path, scope, password, Stale);

        byte[] pair = File.ReadAllBytes(journal);
        Require(pair.Length == 2 * PinSize, "Invalid journal length.");
        Span<byte> checkpoint = scope.AsSpan(ScopeSize - PinSize);
        Require(pair.AsSpan(0, PinSize).SequenceEqual(checkpoint), "Unexpected journal base.");
        Require(pair.AsSpan(PinSize).SequenceEqual(pin), "Saved pin differs from journal candidate.");
        pair.AsSpan(PinSize).CopyTo(checkpoint);
        ulong reopened = Open(path, scope, password, Ok);
        try
        {
            Read(reopened, draft, Ok, replacement.Length, replacement);
        }
        finally
        {
            Status(vlt_lock(reopened), Ok, "lock reopened store");
        }
        Console.WriteLine("Synthetic .NET ABI probe passed.");

        int Retain(nint context, nint previous, nint candidate)
        {
            try
            {
                // A racing lock must leave the live save alone until the call returns.
                var otherThread = System.Threading.Tasks.Task.Run(() => vlt_lock(handle));
                if (otherThread.GetAwaiter().GetResult() != Busy)
                    return 1;
                var bytes = new byte[2 * PinSize];
                Marshal.Copy(previous, bytes, 0, PinSize);
                Marshal.Copy(candidate, bytes, PinSize, PinSize);
                using var file = new FileStream(journal, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                file.Write(bytes);
                file.Flush(flushToDisk: true);
                return 0;
            }
            catch
            {
                // No managed exception may cross the callback boundary.
                return 1;
            }
        }
    }

    static ulong Open(byte[] path, byte[] scope, ReadOnlySpan<byte> input, int expected)
    {
        byte[] password = input.ToArray();
        ulong handle = ulong.MaxValue;
        int result = vlt_open(path, (uint)path.Length, scope, password, (uint)password.Length, ref handle);
        CheckCleared(password, "password");
        Status(result, expected, "open");
        Require((handle != 0) == (expected == Ok), "Unexpected handle after open.");
        return handle;
    }

    static void Read(ulong handle, byte[] selection, int expected, int capacity, ReadOnlySpan<byte> value = default)
    {
        var output = new byte[capacity];
        output.AsSpan().Fill(0xA5);
        try
        {
            Status(vlt_read(handle, selection, output, (uint)capacity, out uint written), expected, "read");
            Require(written == value.Length, "Unexpected read length.");
            if (expected == Ok)
                Require(output.AsSpan().SequenceEqual(value), "Binary value mismatch.");
            else
                CheckCleared(output, "failed read output");
        }
        finally
        {
            Status(vlt_clear(output, (uint)capacity), Ok, "clear");
            CheckCleared(output, "read output");
        }
    }

    static void CheckCleared(byte[] bytes, string name) =>
        Require(!bytes.AsSpan().ContainsAnyExcept((byte)0), $"Uncleared {name}.");

    static void Status(int actual, int expected, string operation) =>
        Require(actual == expected, $"{operation} returned {actual}, expected {expected}.");

    static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    [UnmanagedFunctionPointer(Cdecl)]
    delegate int JournalCallback(nint context, nint previous, nint candidate);

    [DllImport(Library, CallingConvention = Cdecl)]
    static extern uint vlt_abi_version();

    [DllImport(Library, CallingConvention = Cdecl)]
    static extern int vlt_open(byte[] path, uint pathLength, byte[] scope,
        [In, Out] byte[] password, uint passwordLength, ref ulong handle);

    [DllImport(Library, CallingConvention = Cdecl)]
    static extern int vlt_find(ulong handle, byte[] term, uint termLength,
        byte[] label, uint labelLength, [Out] byte[] selection);

    [DllImport(Library, CallingConvention = Cdecl)]
    static extern int vlt_read(ulong handle, byte[] selection, [In, Out] byte[] output,
        uint capacity, out uint written);

    [DllImport(Library, CallingConvention = Cdecl)]
    static extern int vlt_edit(ulong handle, byte[] selection, [In, Out] byte[] value,
        uint valueLength, [Out] byte[] draft);

    [DllImport(Library, CallingConvention = Cdecl)]
    static extern int vlt_save(ulong handle, JournalCallback retain, nint context, [Out] byte[] pin);

    [DllImport(Library, CallingConvention = Cdecl)]
    static extern int vlt_lock(ulong handle);

    [DllImport(Library, CallingConvention = Cdecl)]
    static extern int vlt_clear([In, Out] byte[] buffer, uint length);
}
