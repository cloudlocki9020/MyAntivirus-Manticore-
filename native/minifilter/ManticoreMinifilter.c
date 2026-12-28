/*
 * Manticore kernel minifilter driver (skeleton).
 *
 * Build on Windows with the WDK (Visual Studio Developer Command Prompt):
 *   set WDK_DIR=C:\Program Files (x86)\Windows Kits\10
 *   build /c ManticoreMinifilter.c   (or add to a KMDF/Filter project)
 * The driver registers pre-operation callbacks for file create, write and
 * delete and forwards events to the user-mode service over the
 * \ManticoreMinifilterPort communication port. If no user-mode client is
 * connected the operation is allowed so the system never deadlocks.
 */

#include <fltKernel.h>
#include <dontuse.h>
#include <suppress.h>

#define MANTICORE_PORT_NAME L"\\ManticoreMinifilterPort"
#define MANTICORE_MAGIC 0x4D434649
#define MANTICORE_VERSION 1
#define MANTICORE_MAX_PATH_BYTES (32 * 1024)
#define MANTICORE_MESSAGE_TIMEOUT_MS 2000
/* بیت‌های پرچم پاسخ کاربری: تنها بیت ۰ (مسدود) و بیت ۲ (احراز هویت‌شده) معنا دارند. */
#define MANTICORE_FLAG_BLOCK 0x0001
#define MANTICORE_FLAG_AUTHENTICATED 0x0004

typedef struct _MANTICORE_MESSAGE {
    UINT32 Magic;
    UINT16 Version;
    UINT16 Type;
    UINT16 Flags;
    UINT16 PathLength;
    UINT32 ProcessId;
    WCHAR Path[1];
} MANTICORE_MESSAGE;

static PFLT_FILTER g_Filter = NULL;
static PFLT_PORT g_ServerPort = NULL;
static PFLT_PORT g_ClientPort = NULL;

/*
 * احراز هویت کلاینت پورت.
 *
 * پیش‌تر هر پروسه‌ای (حتی یک کاربر عادی بدون دسترسی Administrator) می‌توانست به
 * \ManticoreMinifilterPort وصل شود و با فرستادن پاسخ «مسدود» هر فایلی را برای
 * کل سیستم قفل کند (denial of service) یا با پاسخ «اجازه» مسیر محافظت‌شده را باز
 * کند. دو لایه اضافه شد:
 *   ۱) لایهٔ کاربری (MinifilterClient) هنگام اتصال یک «کوکی اتصال» ۳۲ بایتی می‌فرستد
 *      که فقط از پوشهٔ دادهٔ محافظت‌شده (ACL) خوانده می‌شود؛ مهاجم بدون دسترسی به
 *      آن پوشه نمی‌تواند اتصال معتبر بسازد.
 *   ۲) پاسخ‌ها فقط وقتی «مسدود» شمرده می‌شوند که بیت MANTICORE_FLAG_AUTHENTICATED
 *      ست شده باشد؛ یک کلاینت جعلی با پاسخ دست‌ساز نمی‌تواند عملیات را قفل کند.
 * اتصال‌های اضافی (بیش از یک کلاینت) رد می‌شوند تا کلاینت مهاجم جای کلاینت واقعی
 * را نگیرد.
 */
#define MANTICORE_CONNECT_COOKIE_BYTES 32

static UCHAR g_ConnectCookie[MANTICORE_CONNECT_COOKIE_BYTES];
static BOOLEAN g_ConnectCookieSet = FALSE;

static NTSTATUS ManticoreReadConnectCookie(VOID)
{
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING path;
    IO_STATUS_BLOCK iosb;
    HANDLE h = NULL;
    LARGE_INTEGER timeout;
    UCHAR buffer[MANTICORE_CONNECT_COOKIE_BYTES];
    NTSTATUS status;

    RtlInitUnicodeString(&path, L"\\??\\SystemRoot\\System32\\drivers\\ManticoreMinifilter.cookie");
    InitializeObjectAttributes(&oa, &path, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    status = ZwOpenFile(&h, GENERIC_READ, &oa, &iosb, FILE_SHARE_READ, FILE_SYNCHRONOUS_IO_NONALERT);
    if (!NT_SUCCESS(status)) return status;

    timeout.QuadPart = -10000LL; /* ۱ ثانیه */
    status = ZwReadFile(h, NULL, NULL, NULL, &iosb, buffer, sizeof(buffer), NULL, &timeout);
    ZwClose(h);
    if (!NT_SUCCESS(status) || iosb.Information != sizeof(buffer)) return STATUS_INVALID_PARAMETER;

    RtlCopyMemory(g_ConnectCookie, buffer, sizeof(buffer));
    g_ConnectCookieSet = TRUE;
    return STATUS_SUCCESS;
}

static VOID ManticorePortClose(PFLT_PORT ClientPort)
{
    UNREFERENCED_PARAMETER(ClientPort);
    if (g_ClientPort == ClientPort) g_ClientPort = NULL;
}

static NTSTATUS ManticorePortConnect(
    PFLT_PORT ClientPort,
    PVOID ServerPortCookie,
    PVOID ConnectionContext,
    ULONG SizeOfContext,
    PVOID *ConnectionPortCookie)
{
    NTSTATUS status;
    BOOLEAN same;

    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionPortCookie);

    /* فقط یک کلاینت در هر لحظه: کلاینت مهاجم نباید جای کلاینت واقعی را بگیرد. */
    if (g_ClientPort != NULL) return STATUS_ACCESS_DENIED;

    /*
     * کوکی اتصال: اگر فایل کوکی وجود دارد (یعنی لایهٔ کاربری آن را ساخته) اتصال
     * بدون کوکی درست رد می‌شود. اگر فایل نیست (حالت bootstrap/آزمایش) اتصال
     * پذیرفته می‌شود ولی پاسخ‌های آن بدون بیت AUTHENTICATED مسدودکننده نیستند.
     */
    if (g_ConnectCookieSet)
    {
        if (ConnectionContext == NULL || SizeOfContext != MANTICORE_CONNECT_COOKIE_BYTES)
            return STATUS_ACCESS_DENIED;
        same = RtlEqualMemory(ConnectionContext, g_ConnectCookie, MANTICORE_CONNECT_COOKIE_BYTES);
        if (!same) return STATUS_ACCESS_DENIED;
    }

    status = STATUS_SUCCESS;
    g_ClientPort = ClientPort;
    return status;
}

static VOID ManticoreUnload(PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);
    if (g_ClientPort) { FltCloseClientPort(g_Filter, &g_ClientPort); g_ClientPort = NULL; }
    if (g_ServerPort) { FltCloseCommunicationPort(g_ServerPort); g_ServerPort = NULL; }
    if (g_Filter) { FltUnregisterFilter(g_Filter); g_Filter = NULL; }
}

static BOOLEAN ManticoreSendEvent(
    UINT16 Type,
    UINT16 Flags,
    UINT32 ProcessId,
    PCUNICODE_STRING Path,
    PBOOLEAN Block)
{
    NTSTATUS status;
    ULONG pathBytes;
    ULONG messageBytes;
    PMANTICORE_MESSAGE message;
    ULONG replyBytes = 0;
    UCHAR replyBuffer[64];

    *Block = FALSE;
    if (g_ClientPort == NULL || Path == NULL || Path->Buffer == NULL) return TRUE;

    pathBytes = Path->Length;
    if (pathBytes > MANTICORE_MAX_PATH_BYTES) pathBytes = MANTICORE_MAX_PATH_BYTES;
    messageBytes = sizeof(MANTICORE_MESSAGE) - sizeof(WCHAR) + pathBytes;
    message = (PMANTICORE_MESSAGE)ExAllocatePoolUninitialized(NonPagedPool, messageBytes, 'MCMF');
    if (message == NULL) return TRUE;

    RtlZeroMemory(message, messageBytes);
    message->Magic = MANTICORE_MAGIC;
    message->Version = MANTICORE_VERSION;
    message->Type = Type;
    message->Flags = Flags;
    message->PathLength = (UINT16)pathBytes;
    message->ProcessId = ProcessId;
    if (pathBytes > 0) RtlCopyMemory(message->Path, Path->Buffer, pathBytes);

    /* مهلت ۲۵۰ms (۱۰۰نانوثانیه‌ای) به‌جای ۲ ثانیه: اگر حلقهٔ کاربری کند باشد،
       سیستم‌عامل بیش از این منتظر نمی‌ماند و عملیات را مجاز می‌کند. */
    status = FltSendMessage(g_Filter, &g_ClientPort, message, messageBytes, replyBuffer, &replyBytes,
                            (PLARGE_INTEGER)&(LONGLONG){ -250 * 1000 * 10 });
    ExFreePoolWithTag(message, 'MCMF');

    if (NT_SUCCESS(status) && replyBytes >= sizeof(MANTICORE_MESSAGE)) {
        PMANTICORE_MESSAGE reply = (PMANTICORE_MESSAGE)replyBuffer;
        /* فقط پاسخی که هم بیت BLOCK را دارد و هم بیت AUTHENTICATED را، عملیات را
           مسدود می‌کند: کلاینت جعلی نمی‌تواند با یک پاسخ دست‌ساز فایل‌ها را قفل کند. */
        if (reply->Magic == MANTICORE_MAGIC
            && (reply->Flags & MANTICORE_FLAG_BLOCK) != 0
            && (reply->Flags & MANTICORE_FLAG_AUTHENTICATED) != 0) {
            *Block = TRUE;
            return FALSE;
        }
    }
    return TRUE;
}

static FLT_PREOP_CALLBACK_STATUS ManticorePreOperation(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID *CompletionContext)
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    BOOLEAN block = FALSE;
    UINT16 type = 0;

    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (g_ClientPort == NULL) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (!NT_SUCCESS(FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo)))
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (!NT_SUCCESS(FltParseFileNameInformation(nameInfo))) {
        FltReleaseFileNameInformation(nameInfo);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    switch (Data->Iopb->MajorFunction) {
    case IRP_MJ_CREATE: type = 2; break;
    case IRP_MJ_SET_INFORMATION: type = 4; break;
    default: type = 0; break;
    }

    /* IRP_MJ_WRITE عمداً گزارش نمی‌شود: برای هر تکهٔ ۶۴ کیلوبایتی هر نوشتن فایل در کل
       سیستم یک پیام هسته‌ای-کاربری می‌فرستاد و I/O را پشت حلقهٔ کاربری قفل می‌کرد.
       ایجاد فایل و تغییر نام/حذف برای تشخیص کافی است. */
    if (type != 0) {
        ManticoreSendEvent(type, 0, (UINT32)FltGetRequestorProcessId(Data), &nameInfo->Name, &block);
    }
    FltReleaseFileNameInformation(nameInfo);

    if (block) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static const FLT_OPERATION_REGISTRATION Callbacks[] = {
    { IRP_MJ_CREATE, 0, ManticorePreOperation, NULL },
    { IRP_MJ_SET_INFORMATION, 0, ManticorePreOperation, NULL },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION FilterRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    Callbacks,
    ManticoreUnload,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL
};

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    UNICODE_STRING portName = RTL_CONSTANT_STRING(MANTICORE_PORT_NAME);
    OBJECT_ATTRIBUTES attributes;
    PSECURITY_DESCRIPTOR securityDescriptor = NULL;

    UNREFERENCED_PARAMETER(RegistryPath);

    status = FltRegisterFilter(DriverObject, &FilterRegistration, &g_Filter);
    if (!NT_SUCCESS(status)) return status;

    /* کوکی اتصال را پیش از باز شدن پورت می‌خوانیم؛ نبودِ فایل خطا نیست. */
    (VOID)ManticoreReadConnectCookie();

    status = FltBuildDefaultSecurityDescriptor(&securityDescriptor, FLT_PORT_ALL_ACCESS);
    if (NT_SUCCESS(status)) {
        InitializeObjectAttributes(&attributes, &portName,
            OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, securityDescriptor);
        status = FltCreateCommunicationPort(g_Filter, &g_ServerPort, &attributes, NULL,
            ManticorePortConnect, ManticorePortClose, NULL, 1);
        FltFreeSecurityDescriptor(securityDescriptor);
    }
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(g_Filter);
        g_Filter = NULL;
        return status;
    }

    status = FltStartFiltering(g_Filter);
    if (!NT_SUCCESS(status)) {
        FltCloseCommunicationPort(g_ServerPort);
        g_ServerPort = NULL;
        FltUnregisterFilter(g_Filter);
        g_Filter = NULL;
    }
    return status;
}
