using Manticore.Realtime;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// استخراج نام فایل اجرایی از خط فرمان رویداد Kernel-Process در ETW.
/// </summary>
public class CommandLineImageNameTests
{
    [Theory]
    [InlineData("\"C:\\Windows\\System32\\cmd.exe\" /c whoami", "cmd.exe")]
    [InlineData("C:\\Users\\a\\AppData\\Local\\Temp\\dropper.exe --silent", "dropper.exe")]
    [InlineData("powershell.exe -enc SQBFAFgA", "powershell.exe")]
    [InlineData("/usr/bin/bash -c id", "bash")]
    [InlineData("  \"C:\\Program Files\\App\\tool.exe\"  ", "tool.exe")]
    public void ExtractImageNameFromCommandLine_ReturnsFileName(string commandLine, string expected)
    {
        Assert.Equal(expected, AdvancedProtectionHost.ExtractImageNameFromCommandLine(commandLine));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void ExtractImageNameFromCommandLine_ReturnsNullForEmpty(string? commandLine)
    {
        Assert.Null(AdvancedProtectionHost.ExtractImageNameFromCommandLine(commandLine));
    }
}
