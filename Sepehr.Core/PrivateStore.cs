using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
namespace Sepehr.Core;
public sealed class SavedState
{
    public List<Profile> Profiles { get; set; }=[];
    public ConnectOptions Options { get; set; }=new();
    public string? Selected { get; set; }
}
public static class PrivateStore
{
    public static string Root => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"SepehrConnect");
    public static void SecureDirectory(string path)
    {
        Directory.CreateDirectory(path);
        var acl=new DirectorySecurity();acl.SetAccessRuleProtection(true,false);
        foreach(var sid in new[]{WindowsIdentity.GetCurrent().User!, new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null),new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null)})
            acl.AddAccessRule(new FileSystemAccessRule(sid,FileSystemRights.FullControl,InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
        new DirectoryInfo(path).SetAccessControl(acl);
    }
    public static void Save(SavedState state)
    {
        SecureDirectory(Root); var bytes=Encoding.UTF8.GetBytes(JsonSerializer.Serialize(state));
        try { File.WriteAllBytes(Path.Combine(Root,"profiles.tmp"),Protect(bytes,true)); File.Move(Path.Combine(Root,"profiles.tmp"),Path.Combine(Root,"profiles.dat"),true); }
        finally {Array.Clear(bytes);}
    }
    public static SavedState Load()
    {
        var path=Path.Combine(Root,"profiles.dat"); if(!File.Exists(path))return new();
        var bytes=Protect(File.ReadAllBytes(path),false);
        try {return JsonSerializer.Deserialize<SavedState>(bytes)??new();}
        finally {Array.Clear(bytes);}
    }
    [StructLayout(LayoutKind.Sequential)] private struct Blob { public int Length; public IntPtr Data; }
    [DllImport("crypt32.dll",SetLastError=true,CharSet=CharSet.Unicode)] private static extern bool CryptProtectData(ref Blob input,string? desc,IntPtr entropy,IntPtr reserved,IntPtr prompt,int flags,out Blob output);
    [DllImport("crypt32.dll",SetLastError=true,CharSet=CharSet.Unicode)] private static extern bool CryptUnprotectData(ref Blob input,IntPtr desc,IntPtr entropy,IntPtr reserved,IntPtr prompt,int flags,out Blob output);
    [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr pointer);
    private static byte[] Protect(byte[] bytes,bool encrypt)
    {
        var input=new Blob{Length=bytes.Length,Data=Marshal.AllocHGlobal(bytes.Length)};Marshal.Copy(bytes,0,input.Data,bytes.Length);
        Blob output=default;
        try {
            bool ok=encrypt?CryptProtectData(ref input,null,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,1,out output):CryptUnprotectData(ref input,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,1,out output);
            if(!ok)throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            var result=new byte[output.Length];Marshal.Copy(output.Data,result,0,result.Length);return result;
        } finally {for(int i=0;i<input.Length;i++)Marshal.WriteByte(input.Data,i,0);Marshal.FreeHGlobal(input.Data);if(output.Data!=IntPtr.Zero){for(int i=0;i<output.Length;i++)Marshal.WriteByte(output.Data,i,0);LocalFree(output.Data);}}
    }
}
