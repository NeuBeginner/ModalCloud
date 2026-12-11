using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Text;
using System.Text.RegularExpressions;

namespace ModalCloudShellExt
{
    [ComVisible(true)]
    [Guid("9A4E8F12-3B7D-4C91-A2E5-8F6C2B402026")]
    [ClassInterface(ClassInterfaceType.None)]
    public class ModalCloudContextMenu : IShellExtInit, IContextMenu
    {
        private string _selectedPath;
        private uint _idCmdFirst;

        private const uint MIIM_STATE = 0x00000001;
        private const uint MIIM_ID = 0x00000002;
        private const uint MIIM_SUBMENU = 0x00000004;
        private const uint MIIM_FTYPE = 0x00000100;
        private const uint MIIM_STRING = 0x00000040;

        private const uint MFT_STRING = 0x00000000;
        private const uint MFT_RADIOCHECK = 0x00000200;
        private const uint MFS_CHECKED = 0x00000008;
        private const uint MFS_UNCHECKED = 0x00000000;

        private const uint CMF_NORMAL = 0x00000000;
        private const uint CMF_DEFAULTONLY = 0x00000001;
        private const uint CMF_VERBSONLY = 0x00000002;
        private const uint CMF_EXPLORE = 0x00000004;

        private const int S_OK = 0;
        private const int E_FAIL = unchecked((int)0x80004005);
        private const int E_INVALIDARG = unchecked((int)0x80070057);
        private const int E_NOTIMPL = unchecked((int)0x80004001);

        private const ushort CF_HDROP = 15;

        public int Initialize(IntPtr pidlFolder, IntPtr pDataObj, IntPtr hKeyProgID)
        {
            _selectedPath = null;
            if (pDataObj == IntPtr.Zero)
                return S_OK;

            var dataObj = Marshal.GetObjectForIUnknown(pDataObj) as IDataObject;
            if (dataObj == null)
                return E_FAIL;

            try
            {
                FORMATETC fmt = new FORMATETC
                {
                    cfFormat = unchecked((short)CF_HDROP),
                    ptd = IntPtr.Zero,
                    dwAspect = DVASPECT.DVASPECT_CONTENT,
                    lindex = -1,
                    tymed = TYMED.TYMED_HGLOBAL
                };

                STGMEDIUM medium;
                try
                {
                    dataObj.GetData(ref fmt, out medium);
                }
                catch
                {
                    return E_FAIL;
                }

                try
                {
                    uint count = DragQueryFileW(medium.unionmember, 0xFFFFFFFF, null, 0);
                    if (count == 1)
                    {
                        var sb = new StringBuilder(4096);
                        if (DragQueryFileW(medium.unionmember, 0, sb, (uint)sb.Capacity) > 0)
                            _selectedPath = sb.ToString();
                    }
                }
                finally
                {
                    ReleaseStgMedium(ref medium);
                }

                return S_OK;
            }
            finally
            {
                try { Marshal.ReleaseComObject(dataObj); } catch { }
            }
        }

        public int QueryContextMenu(IntPtr hMenu, uint indexMenu, uint idCmdFirst, uint idCmdLast, uint uFlags)
        {
            if ((uFlags & CMF_DEFAULTONLY) != 0)
                return MakeResult(0);
            if (string.IsNullOrEmpty(_selectedPath))
                return MakeResult(0);

            bool inVault;
            string currentPolicy = QueryCurrentPolicy(_selectedPath, out inVault);
            if (!inVault)
                return MakeResult(0);

            _idCmdFirst = idCmdFirst;
            IntPtr subMenu = CreatePopupMenu();
            if (subMenu == IntPtr.Zero)
                return MakeResult(0);

            uint pos = 0;
            uint maxCmdOffset = 4;
            string resolvedSelected = ResolveMappedDrivePath(_selectedPath);
            if (currentPolicy == "cloud_locked" && !Directory.Exists(resolvedSelected))
            {
                InsertPlainItem(subMenu, pos++, idCmdFirst + 4, "Открыть / расшифровать (по паролю)...");
                maxCmdOffset = 5;
            }
            InsertPolicyItem(subMenu, pos++, idCmdFirst + 0, "Хранить в обоих местах (ПК + Облако)", currentPolicy == "both");
            InsertPolicyItem(subMenu, pos++, idCmdFirst + 1, "Только в облаке (освободить место на ПК)", currentPolicy == "cloud_only");
            InsertPolicyItem(subMenu, pos++, idCmdFirst + 2, "Оставить только на компе (убрать с Modal)", currentPolicy == "local_only");
            InsertPolicyItem(subMenu, pos++, idCmdFirst + 3, "В облаке под паролем (только на Modal)", currentPolicy == "cloud_locked");

            MENUITEMINFOW rootItem = new MENUITEMINFOW();
            rootItem.cbSize = (uint)Marshal.SizeOf(typeof(MENUITEMINFOW));
            rootItem.fMask = MIIM_STRING | MIIM_SUBMENU | MIIM_FTYPE;
            rootItem.fType = MFT_STRING;
            rootItem.hSubMenu = subMenu;
            rootItem.dwTypeData = "ModalCloud Drive";

            InsertMenuItemW(hMenu, indexMenu, true, ref rootItem);
            return MakeResult((int)maxCmdOffset);
        }

        public int InvokeCommand(IntPtr pici)
        {
            if (string.IsNullOrEmpty(_selectedPath))
                return E_FAIL;

            CMINVOKECOMMANDINFO ici = (CMINVOKECOMMANDINFO)Marshal.PtrToStructure(pici, typeof(CMINVOKECOMMANDINFO));
            if (((ulong)ici.lpVerb.ToInt64() >> 16) != 0)
                return E_FAIL;

            int cmdIndex = ici.lpVerb.ToInt32() & 0xFFFF;
            if (cmdIndex == 4)
            {
                SendActionIpc(_selectedPath, "open_locked");
                return S_OK;
            }
            string policy;
            switch (cmdIndex)
            {
                case 0: policy = "both"; break;
                case 1: policy = "cloud_only"; break;
                case 2: policy = "local_only"; break;
                case 3: policy = "cloud_locked"; break;
                default: return E_INVALIDARG;
            }

            if (!SendSetPolicyIpc(_selectedPath, policy))
            {
                LaunchFallbackCommand(_selectedPath, policy);
            }
            return S_OK;
        }

        public int GetCommandString(UIntPtr idCmd, uint uType, IntPtr pReserved, IntPtr pszName, uint cchMax)
        {
            return E_NOTIMPL;
        }

        private static void InsertPlainItem(IntPtr hMenu, uint pos, uint cmdId, string text)
        {
            MENUITEMINFOW item = new MENUITEMINFOW();
            item.cbSize = (uint)Marshal.SizeOf(typeof(MENUITEMINFOW));
            item.fMask = MIIM_ID | MIIM_STRING | MIIM_FTYPE;
            item.fType = MFT_STRING;
            item.wID = cmdId;
            item.dwTypeData = text;
            InsertMenuItemW(hMenu, pos, true, ref item);
        }

        private static void InsertPolicyItem(IntPtr hMenu, uint pos, uint cmdId, string text, bool isChecked)
        {
            MENUITEMINFOW item = new MENUITEMINFOW();
            item.cbSize = (uint)Marshal.SizeOf(typeof(MENUITEMINFOW));
            item.fMask = MIIM_ID | MIIM_STRING | MIIM_STATE | MIIM_FTYPE;
            item.fType = MFT_STRING | MFT_RADIOCHECK;
            item.fState = isChecked ? MFS_CHECKED : MFS_UNCHECKED;
            item.wID = cmdId;
            item.dwTypeData = text;
            InsertMenuItemW(hMenu, pos, true, ref item);
        }

        private static int MakeResult(int count)
        {
            return count;
        }

        private static string GetAppDir()
        {
            return Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "ModalCloudDrive"
            );
        }

        private static bool TryReadIpc(out int port, out string token)
        {
            port = 0;
            token = null;
            try
            {
                string ipcPath = Path.Combine(GetAppDir(), "ipc.json");
                if (!File.Exists(ipcPath))
                    return false;
                string json = File.ReadAllText(ipcPath, Encoding.UTF8);
                var pm = Regex.Match(json, "\"port\"\\s*:\\s*(\\d+)");
                var tm = Regex.Match(json, "\"token\"\\s*:\\s*\"([^\"]+)\"");
                if (!pm.Success || !tm.Success)
                    return false;
                port = int.Parse(pm.Groups[1].Value);
                token = tm.Groups[1].Value;
                return port > 0;
            }
            catch
            {
                return false;
            }
        }

        private static string EscapeJson(string s)
        {
            return s.Replace("\\", "\\\\").Replace("\"", "\\\"");
        }

        private static string SendIpcJson(string payloadJson, int timeoutMs)
        {
            int port;
            string token;
            if (!TryReadIpc(out port, out token))
                return null;
            try
            {
                using (var client = new TcpClient())
                {
                    var ar = client.BeginConnect("127.0.0.1", port, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(timeoutMs))
                        return null;
                    client.EndConnect(ar);
                    client.ReceiveTimeout = timeoutMs;
                    client.SendTimeout = timeoutMs;

                    string msg = payloadJson.TrimEnd('}') + ",\"token\":\"" + EscapeJson(token) + "\"}";
                    byte[] raw = Encoding.UTF8.GetBytes(msg);
                    var stream = client.GetStream();
                    stream.Write(raw, 0, raw.Length);

                    byte[] buf = new byte[8192];
                    int read = stream.Read(buf, 0, buf.Length);
                    if (read <= 0)
                        return null;
                    return Encoding.UTF8.GetString(buf, 0, read);
                }
            }
            catch
            {
                return null;
            }
        }

        private static string ResolveMappedDrivePath(string path)
        {
            if (string.IsNullOrEmpty(path) || path.Length < 2 || path[1] != ':')
                return path;
            try
            {
                string drive = path.Substring(0, 2).ToUpperInvariant();
                var sb = new StringBuilder(4096);
                uint len = QueryDosDeviceW(drive, sb, (uint)sb.Capacity);
                if (len > 0)
                {
                    string target = sb.ToString();
                    if (target.StartsWith(@"\??\", StringComparison.Ordinal))
                    {
                        string realBase = target.Substring(4).TrimEnd('\\');
                        string tail = path.Length > 2 ? path.Substring(2).TrimStart('\\', '/') : "";
                        return string.IsNullOrEmpty(tail) ? realBase : (realBase + "\\" + tail.Replace('/', '\\'));
                    }
                }
            }
            catch
            {
            }
            return path;
        }

        private static string UnescapeJsonString(string raw)
        {
            if (string.IsNullOrEmpty(raw))
                return raw;
            try
            {
                return Regex.Unescape(raw);
            }
            catch
            {
                return raw.Replace("\\\\", "\\");
            }
        }

        private static bool TryParseIpcPolicy(string resp, out bool inVault, out string policy)
        {
            inVault = false;
            policy = "both";
            if (string.IsNullOrEmpty(resp))
                return false;
            if (Regex.IsMatch(resp, "\"in_vault\"\\s*:\\s*true"))
            {
                inVault = true;
                var m = Regex.Match(resp, "\"policy\"\\s*:\\s*\"([^\"]+)\"");
                if (m.Success)
                    policy = m.Groups[1].Value;
                return true;
            }
            if (Regex.IsMatch(resp, "\"in_vault\"\\s*:\\s*false"))
            {
                inVault = false;
                return true;
            }
            return false;
        }

        private static string QueryCurrentPolicy(string path, out bool inVault)
        {
            inVault = false;
            string resolvedPath = ResolveMappedDrivePath(path);
            string req = "{\"action\":\"get_policy\",\"path\":\"" + EscapeJson(path) + "\"}";
            string resp = SendIpcJson(req, 400);
            string policy;
            if (TryParseIpcPolicy(resp, out inVault, out policy))
            {
                if (inVault)
                    return policy;
            }

            if (!string.Equals(resolvedPath, path, StringComparison.OrdinalIgnoreCase))
            {
                string req2 = "{\"action\":\"get_policy\",\"path\":\"" + EscapeJson(resolvedPath) + "\"}";
                string resp2 = SendIpcJson(req2, 400);
                if (TryParseIpcPolicy(resp2, out inVault, out policy) && inVault)
                    return policy;
            }

            // Fallback если приложение не запущено: проверяем профили и атрибут файла.
            try
            {
                string profPath = Path.Combine(GetAppDir(), "config.json");
                if (File.Exists(profPath))
                {
                    string json = File.ReadAllText(profPath, Encoding.UTF8);
                    string normPath = path.Replace('/', '\\').TrimEnd('\\');
                    string normResolved = resolvedPath.Replace('/', '\\').TrimEnd('\\');
                    foreach (Match m in Regex.Matches(json, "\"local_dir\"\\s*:\\s*\"([^\"]+)\""))
                    {
                        string ld = UnescapeJsonString(m.Groups[1].Value).Replace('/', '\\').TrimEnd('\\');
                        if (string.IsNullOrEmpty(ld))
                            continue;
                        if (normPath.StartsWith(ld + "\\", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(normPath, ld, StringComparison.OrdinalIgnoreCase) ||
                            normResolved.StartsWith(ld + "\\", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(normResolved, ld, StringComparison.OrdinalIgnoreCase))
                        {
                            inVault = true;
                            break;
                        }
                    }
                    if (!inVault)
                    {
                        foreach (Match m in Regex.Matches(json, "\"drive_letter\"\\s*:\\s*\"([^\"]+)\""))
                        {
                            string dl = UnescapeJsonString(m.Groups[1].Value).Trim().TrimEnd('\\');
                            if (string.IsNullOrEmpty(dl) || string.Equals(dl, "AUTO", StringComparison.OrdinalIgnoreCase))
                                continue;
                            if (dl.Length == 1)
                                dl += ":";
                            if (normPath.StartsWith(dl + "\\", StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(normPath, dl, StringComparison.OrdinalIgnoreCase))
                            {
                                inVault = true;
                                break;
                            }
                        }
                    }
                }
                string checkPath = File.Exists(resolvedPath) ? resolvedPath : path;
                if (inVault && File.Exists(checkPath))
                {
                    FileAttributes attrs = File.GetAttributes(checkPath);
                    if (((int)attrs & 0x00400000) != 0 || ((int)attrs & 0x00001000) != 0)
                        return "cloud_only";
                }
            }
            catch
            {
            }
            return "both";
        }

        private static bool SendActionIpc(string path, string action)
        {
            string req = "{\"action\":\"" + action + "\",\"path\":\"" + EscapeJson(path) + "\"}";
            string resp = SendIpcJson(req, 800);
            return !string.IsNullOrEmpty(resp) && Regex.IsMatch(resp, "\"ok\"\\s*:\\s*true");
        }

        private static bool SendSetPolicyIpc(string path, string policy)
        {
            string req = "{\"action\":\"set_policy\",\"path\":\"" + EscapeJson(path) + "\",\"policy\":\"" + policy + "\"}";
            string resp = SendIpcJson(req, 800);
            return !string.IsNullOrEmpty(resp) && Regex.IsMatch(resp, "\"ok\"\\s*:\\s*true");
        }

        private static void LaunchFallbackCommand(string path, string policy)
        {
            try
            {
                string dllDir = Path.GetDirectoryName(typeof(ModalCloudContextMenu).Assembly.Location);
                string cfgPath = Path.Combine(GetAppDir(), "shell_ext_runner.txt");
                if (!File.Exists(cfgPath))
                    return;
                string[] lines = File.ReadAllLines(cfgPath, Encoding.UTF8);
                if (lines.Length < 2)
                    return;
                string pyExe = lines[0].Trim();
                string script = lines[1].Trim();
                var psi = new ProcessStartInfo
                {
                    FileName = pyExe,
                    Arguments = string.Format("\"{0}\" --set-policy {1} \"{2}\"", script, policy, path),
                    UseShellExecute = false,
                    CreateNoWindow = true
                };
                Process.Start(psi);
            }
            catch
            {
            }
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint QueryDosDeviceW(string lpDeviceName, StringBuilder lpTargetPath, uint ucchMax);

        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        private static extern uint DragQueryFileW(IntPtr hDrop, uint iFile, StringBuilder lpszFile, uint cch);

        [DllImport("ole32.dll")]
        private static extern void ReleaseStgMedium(ref STGMEDIUM pmedium);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr CreatePopupMenu();

        [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool InsertMenuItemW(IntPtr hMenu, uint uItem, bool fByPosition, ref MENUITEMINFOW lpmii);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct MENUITEMINFOW
        {
            public uint cbSize;
            public uint fMask;
            public uint fType;
            public uint fState;
            public uint wID;
            public IntPtr hSubMenu;
            public IntPtr hbmpChecked;
            public IntPtr hbmpUnchecked;
            public IntPtr dwItemData;
            public string dwTypeData;
            public uint cch;
            public IntPtr hbmpItem;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct CMINVOKECOMMANDINFO
        {
            public uint cbSize;
            public uint fMask;
            public IntPtr hwnd;
            public IntPtr lpVerb;
            public IntPtr lpParameters;
            public IntPtr lpDirectory;
            public int nShow;
            public uint dwHotKey;
            public IntPtr hIcon;
        }
    }

    [ComImport]
    [Guid("000214E8-0000-0000-C000-000000000046")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    public interface IShellExtInit
    {
        [PreserveSig]
        int Initialize(IntPtr pidlFolder, IntPtr pDataObj, IntPtr hKeyProgID);
    }

    [ComImport]
    [Guid("000214E4-0000-0000-C000-000000000046")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    public interface IContextMenu
    {
        [PreserveSig]
        int QueryContextMenu(IntPtr hMenu, uint indexMenu, uint idCmdFirst, uint idCmdLast, uint uFlags);

        [PreserveSig]
        int InvokeCommand(IntPtr pici);

        [PreserveSig]
        int GetCommandString(UIntPtr idCmd, uint uType, IntPtr pReserved, IntPtr pszName, uint cchMax);
    }
}
