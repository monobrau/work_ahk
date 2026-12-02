#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

Describe 'RemovableIds CID' {
    BeforeAll {
        $script:ToolPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'Get-RemovableIds.ps1'
        . $script:ToolPath
    }

    It 'decodes a published SD CID, including the manufacturing date' {
        $bytes = [byte[]](0x1B, 0x53, 0x4D, 0x46, 0x44, 0x34, 0x51, 0x39, 0x30, 0x3C, 0xC2, 0x5E, 0xC5, 0xA1, 0x78, 0x01)
        ConvertTo-SdCidFields -Bytes $bytes | Should -Be 'MID=1B OID=534D PNM=FD4Q9 PRV=30 PSN=3CC25EC5 MDT=2023-08 RAW=1B534D4644345139303CC25EC5A17801'
    }

    It 'accepts a host buffer that leads with 00 and drops the CRC byte' {
        $bytes = [byte[]](0x00, 0x1B, 0x53, 0x4D, 0x46, 0x44, 0x34, 0x51, 0x39, 0x30, 0x3C, 0xC2, 0x5E, 0xC5, 0xA1, 0x78)
        ConvertTo-SdCidFields -Bytes $bytes | Should -Be 'MID=1B OID=534D PNM=FD4Q9 PRV=30 PSN=3CC25EC5 MDT=2023-08 RAW=001B534D4644345139303CC25EC5A178'
    }

    It 'rejects an empty or non-card buffer' {
        ConvertTo-SdCidFields -Bytes (New-Object byte[] 16) | Should -BeNullOrEmpty
        $garbage = [byte[]](0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x11)
        ConvertTo-SdCidFields -Bytes $garbage | Should -BeNullOrEmpty
    }

    It 'builds an SD command 10 buffer that matches the Windows structure sizes' {
        Add-Type -ErrorAction Stop -TypeDefinition @'
using System.Runtime.InteropServices;
public enum SdCidProbeDcmd { GetVersion, LockChannel, UnlockChannel, DeviceCommand }
[StructLayout(LayoutKind.Sequential)]
public struct SdCidProbeDescriptor {
    public byte Cmd;
    public int CmdClass;
    public int TransferDirection;
    public int TransferType;
    public int ResponseType;
}
[StructLayout(LayoutKind.Sequential)]
public struct SdCidProbeCommand {
    public ushort HeaderSize;
    public ushort Flags;
    public SdCidProbeDcmd Command;
    public ushort ProtocolArgumentSize;
    public uint DeviceDataBufferSize;
    public System.IntPtr Information;
}
'@
        $layout = Get-SffdiskCommandLayout
        $layout.HeaderSize | Should -Be ([Runtime.InteropServices.Marshal]::SizeOf([type][SdCidProbeCommand]))
        $layout.ProtocolArgumentSize | Should -Be ([Runtime.InteropServices.Marshal]::SizeOf([type][SdCidProbeDescriptor]))
        $buf = New-SdSendCidBuffer
        $buf.Length | Should -Be ($layout.HeaderSize + 20 + 16)
        [BitConverter]::ToUInt16($buf, 0) | Should -Be $layout.HeaderSize
        [BitConverter]::ToUInt32($buf, 4) | Should -Be 3
        $buf[$layout.HeaderSize] | Should -Be 10
        [BitConverter]::ToUInt32($buf, $layout.HeaderSize + 16) | Should -Be 4
    }
}
