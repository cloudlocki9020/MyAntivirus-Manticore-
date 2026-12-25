using System.Runtime.InteropServices;
using Manticore.Realtime.Etw;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// چیدمان ساختارهای بومی ETW باید بایت‌به‌بایت با etw.h هم‌خوان باشد؛ یک
/// فیلد جابه‌جا باعث می‌شود OpenTraceW بی‌صدا شکست بخورد و لایه‌ی ETW مرده بماند.
/// این تست‌ها همان انحرافی را می‌گیرند که در بازبینی ۲.۱۸.۰ پیدا شد.
/// </summary>
public class EtwLayoutTests
{
    private static Type Nested(string name)
    {
        var t = typeof(EtwSession).GetNestedType(name, System.Reflection.BindingFlags.NonPublic);
        Assert.NotNull(t);
        return t!;
    }

    private static int Offset(Type t, string field) => (int)Marshal.OffsetOf(t, field);
    private static int Size(Type t) => Marshal.SizeOf(t);

    [Fact]
    public void EventDescriptor_IsSixteenBytes_WithKeywordAtOffsetEight()
    {
        var t = Nested("EventDescriptor");
        Assert.Equal(16, Size(t));
        Assert.Equal(8, Offset(t, "Keyword"));
        Assert.Equal(0, Offset(t, "Id"));
        Assert.Equal(5, Offset(t, "Opcode"));
        Assert.Equal(6, Offset(t, "Task"));
    }

    [Fact]
    public void EventHeader_IsEightyBytes_WithDescriptorAtForty()
    {
        var t = Nested("EventHeader");
        Assert.Equal(80, Size(t));
        Assert.Equal(24, Offset(t, "ProviderId"));
        Assert.Equal(40, Offset(t, "EventDescriptor"));
        Assert.Equal(56, Offset(t, "ProcessorTime"));
        Assert.Equal(64, Offset(t, "ActivityId"));
    }

    [Fact]
    public void EventTraceLogfile_IsFourHundredFiftySixBytes_OnX64()
    {
        if (IntPtr.Size != 8) return; // چیدمان فقط روی x64 بررسی می‌شود
        var t = Nested("EventTraceLogfile");
        Assert.Equal(456, Size(t));
        Assert.Equal(0, Offset(t, "LogFileName"));
        Assert.Equal(8, Offset(t, "LoggerName"));
        Assert.Equal(16, Offset(t, "CurrentTime"));
        Assert.Equal(24, Offset(t, "BuffersRead"));
        Assert.Equal(28, Offset(t, "ProcessTraceMode"));
        Assert.Equal(32, Offset(t, "CurrentEvent"));
        Assert.Equal(128, Offset(t, "LogfileHeader"));
        Assert.Equal(408, Offset(t, "BufferCallback"));
        Assert.Equal(416, Offset(t, "BufferSize"));
        Assert.Equal(432, Offset(t, "EventRecordCallback"));
        Assert.Equal(440, Offset(t, "IsKernelTrace"));
        Assert.Equal(448, Offset(t, "Context"));
    }

    [Fact]
    public void EventRecord_IsOneHundredTwelveBytes_OnX64()
    {
        if (IntPtr.Size != 8) return;
        Assert.Equal(112, Size(Nested("EventRecord")));
        Assert.Equal(86, Offset(Nested("EventRecord"), "UserDataLength"));
        Assert.Equal(96, Offset(Nested("EventRecord"), "UserData"));
    }
}
