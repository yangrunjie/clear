[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $Root,

    [string[]] $LiteralPath = @(),

    [string] $PathFile,

    [string[]] $KeepPath = @(),

    [switch] $Json,

    [switch] $Apply
)

$ErrorActionPreference = 'Stop'
$comparison = [StringComparison]::OrdinalIgnoreCase

function Get-LocalPath {
    param([string] $Path)

    if ([string]::IsNullOrWhiteSpace($Path) -or $Path -notmatch '^[A-Za-z]:[\\/][^:*?"<>|]*$') {
        throw "需要本机盘符下的绝对路径：$Path"
    }

    return [IO.Path]::GetFullPath($Path)
}

function Test-AllowedCloudReparsePoint {
    param([string] $Path)

    # 盘符根目录若带重解析点属性，保守拦截。
    $trimmed = $Path.TrimEnd('\')
    if ($trimmed.Length -le 2) {
        return $false
    }

    if (-not ('ChatArtifactReparse' -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using ComTypes = System.Runtime.InteropServices.ComTypes;

public static class ChatArtifactReparse
{
    private static readonly IntPtr InvalidHandleValue = new IntPtr(-1);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WIN32_FIND_DATAW
    {
        public uint dwFileAttributes;
        public ComTypes.FILETIME ftCreationTime;
        public ComTypes.FILETIME ftLastAccessTime;
        public ComTypes.FILETIME ftLastWriteTime;
        public uint nFileSizeHigh;
        public uint nFileSizeLow;
        public uint dwReserved0;
        public uint dwReserved1;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string cFileName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)]
        public string cAlternateFileName;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr FindFirstFileW(string fileName, out WIN32_FIND_DATAW findFileData);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FindClose(IntPtr findFileHandle);

    public static bool TryGetReparseTag(string path, out uint tag)
    {
        tag = 0;
        WIN32_FIND_DATAW data;
        IntPtr handle = FindFirstFileW(path, out data);
        if (handle == InvalidHandleValue)
        {
            return false;
        }

        try
        {
            const uint fileAttributeReparsePoint = 0x00000400;
            if ((data.dwFileAttributes & fileAttributeReparsePoint) == 0)
            {
                return false;
            }
            tag = data.dwReserved0;
            return true;
        }
        finally
        {
            FindClose(handle);
        }
    }
}
"@
    }

    [uint32] $tag = 0
    if (-not [ChatArtifactReparse]::TryGetReparseTag($trimmed, [ref] $tag)) {
        return $false
    }

    # 仅放行 Windows Cloud Files (OneDrive Files On-Demand) 占位符标记：
    # IO_REPARSE_TAG_CLOUD (0x9000001A) 及 _1 ~ _F (0x9000101A ~ 0x9000F01A)。
    # 符号链接、目录联接、挂载点、AppExecLink 及未知重解析点一律拦截。
    return (($tag -band 0xFFFF0FFF) -eq 0x9000001A)
}

function Assert-NoReparsePoint {
    param([string] $Path)

    $ancestors = [Collections.Generic.Stack[string]]::new()
    $currentPath = $Path
    while ($currentPath) {
        $ancestors.Push($currentPath)
        $currentPath = [IO.Path]::GetDirectoryName($currentPath)
    }

    foreach ($currentPath in $ancestors) {
        $item = Get-Item -LiteralPath $currentPath -Force -ErrorAction SilentlyContinue
        if ($null -eq $item) {
            throw "路径不存在或已被移动：$currentPath"
        }
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -and -not (Test-AllowedCloudReparsePoint $currentPath)) {
            throw "路径含符号链接、挂载点或不受支持的重解析点，已跳过：$currentPath"
        }
    }
}

function Get-RecyclableItem {
    param([string] $Path)

    Assert-NoReparsePoint $Path
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if ($null -eq $item) {
        throw "目标不存在或已被移动：$Path"
    }
    if ($item.PSIsContainer) {
        $directories = [Collections.Generic.Stack[string]]::new()
        $directories.Push($Path)
        while ($directories.Count -gt 0) {
            foreach ($child in Get-ChildItem -LiteralPath ($directories.Pop()) -Force) {
                if (($child.Attributes -band [IO.FileAttributes]::ReparsePoint) -and -not (Test-AllowedCloudReparsePoint $child.FullName)) {
                    throw "待回收目录内存在符号链接、挂载点或不受支持的重解析点：$($child.FullName)"
                }
                if ($child.PSIsContainer) {
                    $directories.Push($child.FullName)
                }
            }
        }
    }
    return $item
}

function Read-PathFile {
    param([string] $FilePath)

    $resolved = Get-LocalPath $FilePath
    Assert-NoReparsePoint $resolved
    $fileItem = Get-Item -LiteralPath $resolved -Force -ErrorAction SilentlyContinue
    if ($null -eq $fileItem -or $fileItem.PSIsContainer) {
        throw "路径清单不是有效文件：$resolved"
    }

    $raw = [IO.File]::ReadAllText($resolved, [Text.UTF8Encoding]::new($false))
    $trimmed = $raw.TrimStart([char]0xFEFF).Trim()
    if ([string]::IsNullOrWhiteSpace($trimmed)) {
        return @()
    }

    if ($trimmed.StartsWith('[')) {
        $parsed = ConvertFrom-Json -InputObject $trimmed
        return @($parsed | ForEach-Object { [string]$_ })
    }

    return @(
        $trimmed -split "\r?\n" |
            ForEach-Object { $_.Trim() } |
            Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    )
}

if ($Apply -and [Threading.Thread]::CurrentThread.ApartmentState -ne [Threading.ApartmentState]::STA) {
    throw "回收操作需要 STA 线程，请使用 powershell.exe -NoProfile -Sta 启动。"
}

$rootPath = Get-LocalPath $Root
$driveRoot = [IO.Path]::GetPathRoot($rootPath)
$rootPath = $rootPath.TrimEnd('\')
if ($rootPath.Length -le 2 -or ([IO.DriveInfo]::new($driveRoot)).DriveType -ne [IO.DriveType]::Fixed) {
    throw "回收范围必须是本机固定磁盘上的指定文件夹：$Root"
}

Assert-NoReparsePoint $rootPath
if (-not (Test-Path -LiteralPath $rootPath -PathType Container)) {
    throw "回收范围不是文件夹：$rootPath"
}

$rawTargets = [Collections.Generic.List[string]]::new()
foreach ($path in $LiteralPath) {
    if (-not [string]::IsNullOrWhiteSpace($path)) {
        $rawTargets.Add($path)
    }
}
if (-not [string]::IsNullOrWhiteSpace($PathFile)) {
    foreach ($path in (Read-PathFile $PathFile)) {
        if (-not [string]::IsNullOrWhiteSpace($path)) {
            $rawTargets.Add($path)
        }
    }
}
if ($rawTargets.Count -eq 0) {
    throw "请通过 -LiteralPath 或 -PathFile 至少提供一个待回收路径。"
}

$rootPrefix = $rootPath + '\'
$protectedPaths = @(foreach ($path in $KeepPath) {
    if ([string]::IsNullOrWhiteSpace($path)) {
        continue
    }
    $resolvedKeep = (Get-LocalPath $path).TrimEnd('\')
    if ($null -ne (Get-Item -LiteralPath $resolvedKeep -Force -ErrorAction SilentlyContinue)) {
        Assert-NoReparsePoint $resolvedKeep
    }
    $resolvedKeep
})

$targetPaths = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($path in $rawTargets) {
    [void]$targetPaths.Add((Get-LocalPath $path).TrimEnd('\'))
}

# 先检查整批路径。允许同批传入目录与其子项，只回收最外层目标。
$targets = @(foreach ($path in $targetPaths) {
    if (-not $path.StartsWith($rootPrefix, $comparison)) {
        throw "目标超出回收范围或等于范围根目录：$path"
    }

    foreach ($protectedPath in $protectedPaths) {
        if ($path.Equals($protectedPath, $comparison) -or
            $path.StartsWith(($protectedPath + '\'), $comparison) -or
            $protectedPath.StartsWith(($path + '\'), $comparison)) {
            throw "目标与保留路径重叠：$path / $protectedPath"
        }
    }

    if ($targetPaths | Where-Object { $path.StartsWith(($_ + '\'), $comparison) }) {
        continue
    }
    Get-RecyclableItem $path
})

if ($Apply -and -not ('ChatArtifactRecycle' -as [type])) {
    # 只绑定 Shell 的 RecycleItem。它返回回收站中的目标对象。
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class ChatArtifactRecycle
{
    [ComImport, Guid("43826D1E-E718-42EE-BC55-A1E261C37BFE"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IShellItem
    {
        void BindToHandler(IntPtr bindContext, ref Guid handler, ref Guid interfaceId,
            [MarshalAs(UnmanagedType.Interface)] out ITransferSource source);
        void GetParent(out IShellItem parent);
    }

    [ComImport, Guid("00ADB003-BDE9-45C6-8E29-D09F9353E108"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface ITransferSource
    {
        // COM 接口按固定顺序分派。前五个方法只用于保留槽位。
        void Advise();
        void Unadvise();
        void SetProperties();
        void OpenItem();
        void MoveItem();

        [PreserveSig]
        int RecycleItem(IShellItem source, IShellItem destination, uint flags, out IShellItem recycled);
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, PreserveSig = false)]
    private static extern void SHCreateItemFromParsingName(string path, IntPtr bindContext,
        ref Guid interfaceId, out IShellItem item);

    [DllImport("shell32.dll", ExactSpelling = true, PreserveSig = false)]
    private static extern void SHGetKnownFolderItem(ref Guid folder, uint flags, IntPtr token,
        ref Guid interfaceId, out IShellItem item);

    public static void Recycle(string path)
    {
        Guid shellItemId = typeof(IShellItem).GUID;
        Guid transferSourceId = typeof(ITransferSource).GUID;
        Guid transferHandler = new Guid("D5E346A1-F753-4932-B403-4574800E2498");
        Guid recycleBinFolder = new Guid("B7534046-3ECB-4C18-BE4E-64CD4CB7D6AC");

        IShellItem item = null;
        IShellItem parent = null;
        IShellItem recycleBin = null;
        IShellItem recycled = null;
        ITransferSource source = null;
        try
        {
            SHCreateItemFromParsingName(path, IntPtr.Zero, ref shellItemId, out item);
            SHGetKnownFolderItem(ref recycleBinFolder, 0, IntPtr.Zero, ref shellItemId, out recycleBin);
            item.GetParent(out parent);
            parent.BindToHandler(IntPtr.Zero, ref transferHandler, ref transferSourceId, out source);
            int result = source.RecycleItem(item, recycleBin, 0, out recycled);
            Marshal.ThrowExceptionForHR(result);
            // Shell 可用该成功状态表示回收完成，无需再处理子项目。
            const int CopyEngineDontProcessChildren = 0x00270008;
            if (recycled == null || (result != 0 && result != CopyEngineDontProcessChildren))
                throw new InvalidOperationException("Shell 未确认回收，返回值 0x" + result.ToString("X8"));
        }
        finally
        {
            foreach (object value in new object[] { recycled, source, recycleBin, parent, item })
                if (value != null)
                    Marshal.ReleaseComObject(value);
        }
    }
}
"@
}

$results = @(foreach ($target in $targets) {
    $status = '预览'
    $detail = ''
    if ($Apply) {
        try {
            $null = Get-RecyclableItem $target.FullName
            [ChatArtifactRecycle]::Recycle($target.FullName)
            if (Test-Path -LiteralPath $target.FullName) {
                throw 'Shell 已返回，但原路径仍存在。'
            }
            $status = '已回收'
        }
        catch {
            $status = '回收未确认'
            $detail = $_.Exception.GetBaseException().Message
        }
    }

    [pscustomobject]@{
        Path = $target.FullName
        Kind = if ($target.PSIsContainer) { '目录' } else { '文件' }
        Status = $status
        Detail = $detail
    }
})

if ($Json) {
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
    ConvertTo-Json -InputObject @($results) -Depth 3
}
else {
    $results
}

if ($Apply -and ($results | Where-Object { $_.Status -ne '已回收' })) {
    exit 1
}
