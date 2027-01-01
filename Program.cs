// ASP.NET Core 9 MVC｜匿名九階段申請網站｜資安全域基準
// 適用：VS 2022、Windows/IIS、同源 Razor + jQuery、Step1～Step9、內部 SOAP。
// 重要：本檔不包含實際九階段商業規則、資料庫交易或 WCF/ASMX 的代理類別。
// 所有受保護 MVC Action 預設拒絕；必須接入真正的 Workflow Service 才能操作。
// 正式部署前請依文末設定範例、IIS/WAF/防火牆及公司資安政策完成整合驗證。

using System;
using System.ComponentModel.DataAnnotations;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Http.Timeouts;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Controllers;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ApplicationSecurity;

// ==========================================================
// 01. 建立 Builder、區分 Debug 與執行環境
// ==========================================================
var builder = WebApplication.CreateBuilder(args); // 載入組態、DI、Logging、Web Server。

bool relaxedDevelopment = false; // 預設使用嚴格政策，包括未定義 DEBUG 的版本。
#if DEBUG
relaxedDevelopment = builder.Environment.IsDevelopment(); // 只有 Debug + Development 才放寬。
#endif

int sessionMinutes = relaxedDevelopment ? 120 : 30; // Session 閒置上限，非絕對流程期限。
int globalPerIp = relaxedDevelopment ? 1000 : 120; // 每 IP 每分鐘請求額度。
int startPerIp = relaxedDevelopment ? 100 : 5; // 開始申請每 IP 每分鐘額度。
int submitPerIp = relaxedDevelopment ? 100 : 3; // 最終送件每 IP 每分鐘額度。
int concurrentRequests = relaxedDevelopment ? 128 : 64; // 每個程序全域並行請求上限。
long maxRequestSize = (relaxedDevelopment ? 50L : 10L) * 1024 * 1024; // 整體 Request Body 上限（Bytes）。
int requestTimeoutSeconds = relaxedDevelopment ? 120 : 30; // 一般請求逾時秒數。
int submitTimeoutSeconds = relaxedDevelopment ? 180 : 60; // 最終送件逾時秒數。
// 以上均為初始試行數值，請根據真實流量、附件大小與 SOAP SLA 調整。

// ==========================================================
// 02. Host Filtering
// ==========================================================
var allowedHosts = builder.Configuration["AllowedHosts"]; // 讀取允許的 Host 名稱。
if (relaxedDevelopment && (string.IsNullOrWhiteSpace(allowedHosts) || allowedHosts == "*"))
{
    builder.Configuration["AllowedHosts"] = "localhost;127.0.0.1;[::1]"; // 本機預設允許清單。
}
else if (!relaxedDevelopment &&
         (string.IsNullOrWhiteSpace(allowedHosts) || allowedHosts.Contains('*') ||
          allowedHosts.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Length == 0))
{
    throw new InvalidOperationException("非開發環境必須設定明確的 AllowedHosts。"); // 避免正式環境過度開放。
}
// Windows IIS Site Binding 也必須限制主機名稱；Host Filtering 不等於防火牆。

// ==========================================================
// 03. Forwarded Headers（僅有已確認的 WAF/Reverse Proxy 時）
// ==========================================================
var trustedProxyStrings = builder.Configuration
    .GetSection("Security:TrustedProxies").Get<string[]>() ?? Array.Empty<string>(); // 預設不增加自訂代理信任。

if (trustedProxyStrings.Length > 0)
{
    var trustedProxies = trustedProxyStrings.Select(IPAddress.Parse).ToArray(); // 不合法 IP 直接在啟動時失敗。

    builder.Services.Configure<ForwardedHeadersOptions>(options =>
    {
        options.ForwardedHeaders = ForwardedHeaders.XForwardedFor |
                                   ForwardedHeaders.XForwardedProto; // 只取原始 IP 與協定，不接收轉送 Host。
        options.KnownNetworks.Clear(); // 清除預設網段後，必須加入精確的已知代理。
        options.KnownProxies.Clear(); // 不可以清空後不新增任何信任清單。
        foreach (var proxy in trustedProxies)
        {
            options.KnownProxies.Add(proxy); // 只信任設定檔指定的真實代理 IP。
        }
        options.ForwardLimit = 1; // 假定僅有一層代理；多層拓撲需另行配置。
    });
}
// IIS Out-of-Process 本身有整合轉送機制；不要盲目重複處理。
// 代理須覆寫/清理外部傳入的轉送標頭，IIS Origin 也應禁止被外部繞過直連。

// ==========================================================
// 04. MVC、全域 CSRF、輸入與驗證限制
// ==========================================================
builder.Services.AddScoped<WorkflowGuardFilter>(); // 全域流程守門 Resource Filter（本檔下方定義）。
builder.Services.AddScoped<IWorkflowAccessValidator, DenyWorkflowAccessValidator>(); // TODO：換成真正的流程服務 Adapter；預設拒絕。

builder.Services.AddControllersWithViews(options =>
{
    options.Filters.Add(new AutoValidateAntiforgeryTokenAttribute()); // 自動驗證 POST 等非安全 HTTP Method。
    options.Filters.AddService<WorkflowGuardFilter>(); // 所有 MVC Action 預設必須明確宣告合法用途。
    options.MaxModelBindingCollectionSize = 256; // 限制複雜集合的 Model Binding 元素數量。
    options.MaxModelBindingRecursionDepth = 16; // 限制繫結物件深度。
    options.MaxValidationDepth = 16; // 限制驗證物件圖深度。
    options.MaxModelValidationErrors = 50; // 最多記錄的 ModelState 錯誤數量。
    options.AllowEmptyInputInBodyModelBinding = false; // 不把空白 Body 視為有效輸入。
})
.AddJsonOptions(options =>
{
    options.JsonSerializerOptions.MaxDepth = 16; // 限制 JSON 巢狀深度。
    options.JsonSerializerOptions.AllowTrailingCommas = false; // 不接受尾端多餘逗號。
    options.JsonSerializerOptions.ReadCommentHandling = JsonCommentHandling.Disallow; // 不接受 JSON 註解。
    options.AllowInputFormatterExceptionMessages = false; // 避免解析例外詳細訊息進入 ModelState。
    // 保留 System.Text.Json 安全預設 Encoder，避免使用 UnsafeRelaxedJsonEscaping。
})
.AddSessionStateTempDataProvider(); // 短暫提示訊息也使用伺服器 Session；不要用 TempData 累積完整申請資料。

// ==========================================================
// 05. Anti-Forgery Cookie 設定
// ==========================================================
builder.Services.AddAntiforgery(options =>
{
    options.HeaderName = "X-CSRF-TOKEN"; // AJAX/Fetch 使用此 Header 傳送 Request Token。
    options.Cookie.Name = "__Host-Application-CSRF"; // Host-only 安全前綴；需 Secure、Path=/、不設 Domain。
    options.Cookie.HttpOnly = true; // 禁止 JavaScript 直接讀取 Cookie。
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always; // 所有環境均只允許 HTTPS。
    options.Cookie.SameSite = SameSiteMode.Strict; // 完全同源申請網站適用；跨站驗證回跳須重評估。
    options.Cookie.Path = "/"; // __Host- 前綴必備。
    options.Cookie.Domain = null; // 不允許跨子網域共享此 Cookie。
});
// Razor POST Form 使用 Tag Helper 自動產生 Token，或 @Html.AntiForgeryToken()。
// AJAX 從表單隱藏欄位取 Request Token，而非從 HttpOnly Cookie 取。
// GET 不得建立、修改、刪除或送件；CSRF Token 不代表已完成任何 Step。

// ==========================================================
// 06. Session（無登入網站仍需流程持有資格）
// ==========================================================
if (!relaxedDevelopment &&
    !builder.Configuration.GetValue<bool>("Security:SingleInstanceSession"))
{
    throw new InvalidOperationException(
        "請確認單一 IIS Worker 的 Session 部署，或改用 Redis/SQL Server 的 IDistributedCache 並移除此檢查。"); // 避免誤將 Memory Cache 當成多機共用。
}

builder.Services.AddDistributedMemoryCache(); // 僅適用單一程序；IIS 回收可能遺失 Session。
// 多機/多 Worker：改用 AddStackExchangeRedisCache 或 AddDistributedSqlServerCache（需套件、正式連線設定）。
builder.Services.AddSession(options =>
{
    options.IdleTimeout = TimeSpan.FromMinutes(sessionMinutes); // 控制 Server Session 閒置時間。
    options.IOTimeout = TimeSpan.FromSeconds(10); // 限制 Session 儲存載入/提交的 I/O 等待時間。
    options.Cookie.Name = "__Host-Application-Session"; // Session Cookie 僅包含受保護的識別資訊。
    options.Cookie.HttpOnly = true; // 禁止 JavaScript 讀取。
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always; // 所有環境只允許 HTTPS。
    options.Cookie.SameSite = SameSiteMode.Strict; // 降低跨站攜帶 Session 的風險。
    options.Cookie.Path = "/"; // __Host- 必備。
    options.Cookie.Domain = null; // 不跨子網域。
    options.Cookie.IsEssential = true; // 申請流程必需 Cookie；不是個資/隱私權同意的替代。
});
builder.Services.AddHttpContextAccessor(); // 供 Request Scope 的 Service/Filter 取得 HttpContext。
// Session 只保存 ApplicationId 與伺服器產生的 OwnerToken；完整資料優先放 DB/Redis。
// Session 為非鎖定，不能只靠 Session CurrentStep 實現並行控制或防重複送件。

// ==========================================================
// 07. HTTPS 與 HSTS
// ==========================================================
builder.Services.AddHttpsRedirection(options =>
{
    options.RedirectStatusCode = StatusCodes.Status308PermanentRedirect; // 保留 HTTP Method 的永久轉址。
    if (!relaxedDevelopment && !builder.Environment.IsDevelopment())
    {
        options.HttpsPort = 443; // IIS 正式站假設 HTTPS 443；本機由 launchSettings 等判斷。
    }
});
builder.Services.AddHsts(options =>
{
    options.MaxAge = TimeSpan.FromDays(365); // 正式政策：瀏覽器記住 HTTPS 一年。
    options.IncludeSubDomains = false; // 確認全部子網域支援 HTTPS 才考慮啟用。
    options.Preload = false; // 不自動加入 preload list。
});
// HTTPS 轉址不能保護已透過 HTTP 傳送的個資。TLS 憑證、協定及站台 Binding 必須在 IIS/WAF 設定。

// ==========================================================
// 08. Rate Limiting：全域 IP + 全域並行 + 具名 Policy
// ==========================================================
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests; // 超過額度回傳 429。
    options.OnRejected = (context, _) =>
    {
        if (context.Lease.TryGetMetadata(MetadataName.RetryAfter, out var retryAfter))
        {
            context.HttpContext.Response.Headers["Retry-After"] =
                Math.Max(1, (int)Math.Ceiling(retryAfter.TotalSeconds)).ToString(CultureInfo.InvariantCulture); // 如有可用資訊，告知等待秒數。
        }
        context.HttpContext.Response.Headers["Cache-Control"] = "no-store"; // 不快取拒絕回應。
        return ValueTask.CompletedTask; // 不回傳任何敏感資料。
    };

    var perIpLimiter = PartitionedRateLimiter.Create<HttpContext, string>(context =>
        IpFixedWindow(context, globalPerIp)); // 每個來源 IP 的固定視窗。

    var globalConcurrencyLimiter = PartitionedRateLimiter.Create<HttpContext, string>(context =>
        RateLimitPartition.GetConcurrencyLimiter("all-requests", partitionKey => new ConcurrencyLimiterOptions
        {
            PermitLimit = concurrentRequests, // 全程序同時間執行 Request 的上限。
            QueueLimit = 0, // 不排隊，以免積壓耗盡資源。
            QueueProcessingOrder = QueueProcessingOrder.OldestFirst // 若未來允許排隊，先到先處理。
        }));

    options.GlobalLimiter = PartitionedRateLimiter.CreateChained(
        perIpLimiter, globalConcurrencyLimiter); // 兩種限制均必須通過。

    options.AddPolicy("StartApplication", context =>
        IpFixedWindow(context, startPerIp)); // Step1 POST：需在 Action 使用 EnableRateLimiting。
    options.AddPolicy("SubmitApplication", context =>
        IpFixedWindow(context, submitPerIp)); // Step9 POST：需在 Action 使用 EnableRateLimiting。
});
// 若有 OTP/CAPTCHA，應另加「流程 + 驗證對象」的錯誤與頻率上限。
// 此處 IP 限制按程序計數，無法防止分散式 Bot；多機需 WAF 或分散式額度。
// 不可相信前端自行提供的 IP Header；共用 NAT 可能使多位使用者共享額度。
// SOAP Adapter 仍宜有獨立並行上限、固定端點、逾時、監控；本項不是 SOAP 服務專屬限流。

// ==========================================================
// 09. Kestrel、IIS、Form 請求資源限制
// ==========================================================
builder.WebHost.ConfigureKestrel(options =>
{
    options.AddServerHeader = false; // 僅移除 Kestrel Server Header；IIS/WAF 須另外設定。
    options.AllowSynchronousIO = false; // 避免不必要的同步 HTTP I/O。
    options.Limits.MaxRequestBodySize = maxRequestSize; // Request Body 總大小。
    options.Limits.MaxRequestHeadersTotalSize = 16 * 1024; // Header 總大小 16 KiB。
    options.Limits.MaxRequestHeaderCount = 50; // Header 數量上限。
    options.Limits.MaxRequestLineSize = 4 * 1024; // Request Line 大小上限。
    options.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(30); // 接收 Header 等待時間。
    options.Limits.KeepAliveTimeout = TimeSpan.FromMinutes(2); // 閒置連線等待時間，非 Action 執行逾時。
});
builder.Services.Configure<IISServerOptions>(options =>
{
    options.MaxRequestBodySize = maxRequestSize; // IIS In-Process ASP.NET Core Body 上限。
    options.AllowSynchronousIO = false; // 不允許同步 HTTP I/O。
});
builder.Services.Configure<FormOptions>(options =>
{
    options.MultipartBodyLengthLimit = maxRequestSize; // 各 Multipart Body 大小上限。
    options.ValueCountLimit = 256; // 表單 Value 數量上限。
    options.KeyLengthLimit = 256; // URL-encoded 欄位 Key 長度上限。
    options.ValueLengthLimit = 64 * 1024; // URL-encoded 欄位 Value 長度上限。
    options.MultipartHeadersCountLimit = 16; // 每個 Multipart 區段 Header 數量。
    options.MultipartHeadersLengthLimit = 8 * 1024; // 每個 Multipart 區段 Header 長度。
    options.MultipartBoundaryLengthLimit = 128; // Multipart Boundary 長度。
});
// IIS/HTTP.sys/WAF 的限制不由 Kestrel 設定取代；web.config 的 Request Filtering 務必同步。
// 附件必須另檢查內容、副檔名、惡意程式、實際大小、路徑與資料存取權限。

// ==========================================================
// 10. Request Timeout（與 Header Timeout 不同）
// ==========================================================
builder.Services.AddRequestTimeouts(options =>
{
    options.DefaultPolicy = new RequestTimeoutPolicy
    {
        Timeout = TimeSpan.FromSeconds(requestTimeoutSeconds), // 一般 MVC 請求執行時間。
        TimeoutStatusCode = StatusCodes.Status504GatewayTimeout // 逾時未處理時回傳 504。
    };
    options.AddPolicy("SubmitApplication", new RequestTimeoutPolicy
    {
        Timeout = TimeSpan.FromSeconds(submitTimeoutSeconds), // Step9 送件較長等待。
        TimeoutStatusCode = StatusCodes.Status504GatewayTimeout
    });
});
// Step9 POST 使用 [RequestTimeout("SubmitApplication")]。
// 此 Timeout 發出 RequestAborted 取消訊號；不是強制終止任意同步工作。
// 資料庫/非同步 I/O 應接收 CancellationToken；WCF/ASMX 要自己設定 Binding/Client 逾時。
// 接收 504 不代表後端未處理成功，不可盲目重試最終送件；須查詢 SubmissionId。

// ==========================================================
// 11. Data Protection（CSRF、Session 識別資訊）
// ==========================================================
string? applicationName = builder.Configuration["Security:ApplicationName"]; // 每個應用程式的固定且唯一名稱。
if (!relaxedDevelopment && string.IsNullOrWhiteSpace(applicationName))
{
    throw new InvalidOperationException("非開發環境必須設定 Security:ApplicationName。"); // 避免不同應用程式共用識別。
}

var dataProtection = builder.Services.AddDataProtection()
    .SetApplicationName((applicationName ?? "ApplicationWebsite.Local") + "." + builder.Environment.EnvironmentName)
    .SetDefaultKeyLifetime(TimeSpan.FromDays(90)); // 設定新金鑰使用期限；不應定期刪除仍需解密的舊金鑰。

if (!relaxedDevelopment)
{
    string? keyDirectory = builder.Configuration["Security:KeyDirectory"]; // 由正式環境組態指定私有目錄。
    if (string.IsNullOrWhiteSpace(keyDirectory) || !Path.IsPathFullyQualified(keyDirectory) ||
        !Directory.Exists(keyDirectory))
    {
        throw new InvalidOperationException("請事先建立並授權 Security:KeyDirectory 的絕對路徑。"); // 沒有安全金鑰目錄則拒絕啟動。
    }

    string relativeToContent = Path.GetRelativePath(builder.Environment.ContentRootPath, Path.GetFullPath(keyDirectory)); // 檢查金鑰目錄位置。
    if (!Path.IsPathFullyQualified(relativeToContent) &&
        relativeToContent != ".." &&
        !relativeToContent.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal))
    {
        throw new InvalidOperationException("金鑰目錄必須位於網站內容根目錄之外。"); // 防止將 Key Ring 放入網站檔案目錄。
    }

    // 此分支採單機 Windows/IIS + 專用 AppPool 身分 + 使用者 DPAPI。
    if (!OperatingSystem.IsWindows())
    {
        throw new PlatformNotSupportedException("此正式設定使用 Windows DPAPI；其他平台須另配置金鑰保護。");
    }

    dataProtection.PersistKeysToFileSystem(new DirectoryInfo(keyDirectory)) // 金鑰持久化至網站之外。
                  .ProtectKeysWithDpapi(); // 以當前 Windows 帳號保護靜態金鑰。
}
// 需設定 IIS AppPool 身分、使用者設定檔、資料夾 ACL、備份及恢復策略。
// 若自訂 WebRoot 在 ContentRoot 外，還要確認金鑰目錄不在其內，也不可被任何靜態檔案端點公開。
// 多台 Web Server：改為共用 Key Ring + 適當憑證加密，不要直接共用使用者 DPAPI。
// Data Protection 不會自動加密 Session 內容、資料庫 JSON 或附件。

// ==========================================================
// 12. Workflow Options 與實際商業服務接入
// ==========================================================
builder.Services.AddOptions<ApplicationWorkflowSecurityOptions>()
    .Configure(options =>
    {
        options.ExpirationMinutes = relaxedDevelopment ? 120 : 30; // 閒置期限。
        options.MaxLifetimeMinutes = relaxedDevelopment ? 480 : 120; // 絕對期限。
    })
    .BindConfiguration("Workflow") // 可由 appsettings 環境設定覆寫。
    .ValidateDataAnnotations() // 執行 Range 檢查。
    .Validate(options => options.MaxLifetimeMinutes >= options.ExpirationMinutes,
              "絕對有效期限不得短於閒置有效期限。") // 跨欄位設定檢核。
    .ValidateOnStart(); // 啟動時拒絕錯誤組態。

// TODO：在原專案完成實作後，加入實際註冊（請使用原專案 Namespace）。
// builder.Services.AddScoped<IApplicationWorkflowService, ApplicationWorkflowService>();
// builder.Services.AddScoped<IWorkflowRepository, WorkflowRepository>();
// 將第 04 區的 IWorkflowAccessValidator 改為實際 Adapter，呼叫 Workflow Service 驗證流程持有資格。
// 所有 GET/POST/AJAX Action 都透過伺服器端權威狀態，而非收到的 Step、ApplicationId、Hidden Input 決定權限。
// 每一步更新必須檢核 OwnerToken、CurrentStep、Status、雙重期限、Version，並在原子交易內保存資料。
// Step9 必須完整重新驗證後才能原子更新 Submitting；由後端對 SubmissionId 實作唯一約束與冪等性。
// 設定 Options 本身不會自動執行逾期、鎖定、狀態更新、資料清除或防重複送件。

// ==========================================================
// 13. Logging（保留預設 Providers，不輸出敏感 Request/Response）
// ==========================================================
builder.Logging.AddFilter("Microsoft.AspNetCore",
    relaxedDevelopment ? LogLevel.Information : LogLevel.Warning); // 正式環境降低框架細節。
builder.Logging.AddFilter("System.Net.Http.HttpClient", LogLevel.Warning); // 減少 HTTP Client URL/追蹤資訊輸出。
// 保留 .NET 預設 Console/Debug/EventSource/Windows EventLog 等可用 Provider。
// 不啟用記錄 Request Body、Response Body、Cookie、Authorization Header 的 HTTP Logging。
// 業務資安事件應另外記錄：流程違規、驗證失敗、重複送件、SOAP 錯誤；記錄事件碼，不寫入個資或 Token。
// 即使 Development 也不能使用真實個資或讓例外、SOAP Fault、URL 把個資寫入日誌。

// ==========================================================
// 14. 建立應用程式、檢查必要的流程服務
// ==========================================================
var app = builder.Build(); // DI 容器建立完成，接下來配置 HTTP Pipeline。
if (!relaxedDevelopment)
{
    using var scope = app.Services.CreateScope(); // 從 Scoped 容器取出流程服務。
    if (scope.ServiceProvider.GetRequiredService<IWorkflowAccessValidator>() is DenyWorkflowAccessValidator)
    {
        throw new InvalidOperationException("正式/測試環境尚未接入真正的 Workflow Access Validator。"); // 防止上線後流程守門只有佔位實作。
    }
}
// 這裡不需要 Cookie Authentication、登入 FallbackPolicy、Role Authorization 或 CORS。
// 若未來增加登入管理系統，須另外建立認證與授權政策，不可用此匿名流程取代真正身分驗證。

// ==========================================================
// 15. Forwarded Headers（先修正 IP / scheme）
// ==========================================================
if (trustedProxyStrings.Length > 0)
{
    app.UseForwardedHeaders(); // 必須在 HSTS、HTTPS Redirection、IP Rate Limiting 之前執行。
}

// ==========================================================
// 16. Security Headers（含錯誤與限流回應）
// ==========================================================
string csp =
    "default-src 'self'; " + // 資源預設僅允許本站。
    "script-src 'self'; " + // JS 只允許本站；舊版 inline script 移至外部檔案或導入 nonce/hash。
    "style-src 'self'; " + // CSS 只允許本站；inline CSS/jQuery UI 需實際測試。
    "img-src 'self' data:; " + // 允許本站圖片及必要的 data: 圖片。
    "font-src 'self'; " + // 字型限本站。
    "connect-src 'self'; " + // AJAX/Fetch/WebSocket 等連線限本站，不應直接呼叫內部 SOAP。
    "object-src 'none'; " + // 禁止 plug-in/object/embed。
    "frame-ancestors 'none'; " + // 禁止其他網頁 iframe 嵌入本網站（Clickjacking）。
    "base-uri 'self'; " + // 限制 HTML base URL。
    "form-action 'self'; "; // 表單僅提交本站；外部身分核驗需另行評估。

app.Use(async (context, next) =>
{
    context.Response.OnStarting(() =>
    {
        var headers = context.Response.Headers; // Response Headers 正式送出前設定。
        headers["X-Content-Type-Options"] = "nosniff"; // 禁止瀏覽器推測 MIME Type。
        headers["X-Frame-Options"] = "DENY"; // 兼容較舊客戶端的 Clickjacking 防護。
        headers["Referrer-Policy"] = "no-referrer"; // 不將本文 URL 放入 Referrer。
        headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"; // 不使用上述瀏覽器功能。
        headers["Cross-Origin-Opener-Policy"] = "same-origin"; // 跨來源視窗隔離；第三方驗證彈窗需測試。
        headers["Cross-Origin-Resource-Policy"] = "same-origin"; // 限制其他來源載入本站資源。
        headers["X-XSS-Protection"] = "0"; // 停用過時的瀏覽器 XSS Auditor；改依賴正確編碼與 CSP。
        headers[relaxedDevelopment ? "Content-Security-Policy-Report-Only" :
                                    "Content-Security-Policy"] = csp; // Debug 本機先報告；其他環境強制執行。
        headers.Remove("X-Powered-By"); // 只移除此應用程式可控制的 Header。
        headers.Remove("X-AspNet-Version"); // 減少版本資訊。
        headers.Remove("X-AspNetMvc-Version"); // 減少舊 MVC 版本資訊。
        return Task.CompletedTask; // 通知 OnStarting 執行完成。
    });
    await next(); // 繼續執行 Pipeline。
});
// 若有 WebCam 掃證、CDN、SSO/OTP 回跳或外部元件，必須調整精確白名單並測試。
// CSP Report-Only 不會阻擋違規，也未設定集中式 CSP Report Endpoint；可先用 Console 觀察。

// ==========================================================
// 17. 全域 Exception Handling / HSTS
// ==========================================================
if (relaxedDevelopment)
{
    app.UseDeveloperExceptionPage(); // 只有本機可信 Debug + Development 才允許詳細例外。
}
else
{
    // 使用內部錯誤分支，不重新路由到 Workflow Filter，也不需公開錯誤 Action。
    app.UseExceptionHandler(errorApp =>
    {
        errorApp.Run(async context =>
        {
            context.Response.StatusCode = StatusCodes.Status500InternalServerError; // 一般伺服器錯誤。
            context.Response.Headers["Cache-Control"] = "no-store"; // 不快取錯誤內容。
            context.Response.ContentType = "text/plain; charset=utf-8"; // 純文字一般性錯誤訊息。
            await context.Response.WriteAsync("系統暫時無法處理，請稍後再試。"); // 不暴露 Stack Trace、SQL、SOAP Fault。
        });
    });
    if (!app.Environment.IsDevelopment())
    {
        app.UseHsts(); // 只在非 Development 的 HTTPS 回應加上 HSTS。
    }
}
app.UseHttpsRedirection(); // 請求在後續處理前轉向 HTTPS。

// ==========================================================
// 18. HTTP Method 白名單
// ==========================================================
app.Use(async (context, next) =>
{
    string method = context.Request.Method; // 取得真正的 HTTP Method。
    if (!HttpMethods.IsGet(method) && !HttpMethods.IsHead(method) && !HttpMethods.IsPost(method))
    {
        context.Response.StatusCode = StatusCodes.Status405MethodNotAllowed; // 假設此網站只需要 GET/HEAD/POST。
        context.Response.Headers["Allow"] = "GET, HEAD, POST"; // 回傳本網站支援的方法。
        context.Response.Headers["Cache-Control"] = "no-store"; // 不快取拒絕回應。
        return; // 不讓其他 HTTP Method 繼續至 MVC。
    }
    await next(); // 合法 HTTP Method 繼續處理。
});
// 此限制不取代每個 Action 的 [HttpGet]/[HttpPost]；如果業務確實需要 PUT/PATCH/DELETE，再逐一審核加入。
// 不啟用 HTTP Method Override、CORS、Directory Browsing 或 ServeUnknownFileTypes。

// ==========================================================
// 19. Routing 與 No-Cache（不限特定 URL 字首）
// ==========================================================
app.UseRouting(); // 先辨識 Endpoint，讓 Rate Limiter/Request Timeout/Cache 政策取得 Metadata。

app.Use(async (context, next) =>
{
    if (context.GetEndpoint()?.Metadata.GetMetadata<ControllerActionDescriptor>() is not null)
    {
        context.Response.OnStarting(() =>
        {
            context.Response.Headers["Cache-Control"] = "no-store, no-cache, max-age=0"; // 所有 MVC 回應禁止儲存。
            context.Response.Headers["Pragma"] = "no-cache"; // 相容舊式 HTTP 客戶端。
            context.Response.Headers["Expires"] = "0"; // 視為過期。
            return Task.CompletedTask;
        });
    }
    await next(); // MVC 回應的 CSRF 失敗、流程拒絕及限流等也能套用標頭。
});
// 靜態 CSS/JS/圖片保留正常快取。no-store 不能保證瀏覽器絕不顯示歷史頁面；每個 GET/POST 仍須驗證流程。
// 若另新增 Minimal API、檔案下載 Endpoint 等敏感資料出口，須獨立納入 no-store 與流程授權。

// ==========================================================
// 20. Rate Limiting、Timeout、Session
// ==========================================================
app.UseRateLimiter(); // 先限制 IP 與並行，再分配後續 Session/業務資源。
app.UseRequestTimeouts(); // Routing 之後、Endpoint 之前執行 Timeout Policy。
app.UseSession(); // MVC Controller/Resource Filter/Service 可取得 Server Side Session。
// 目前 Rate Limiting 只用 IP；若具名政策改讀 Session，需重新設計中介軟體先後順序。
// MVC 執行時先經 CSRF Authorization Filter，再執行 Workflow Resource Filter，之後才 Model Binding/Action。

// ==========================================================
// 21. .NET 9 靜態資源與 MVC Endpoint
// ==========================================================
app.MapStaticAssets(); // 建置時已知 wwwroot/RCL 公開 CSS、JS、圖片等。
// 不加入 UseStaticFiles，避免覆蓋 MapStaticAssets 的最佳化；若需要動態公開檔案，再明確指定獨立公開目錄。
// wwwroot 絕對不可放個資、暫存附件、憑證、金鑰、設定檔、後端資料或 SOAP WSDL 的私有副本。

app.MapControllerRoute(
    name: "default", // MVC 傳統路由名稱。
    pattern: "{controller=Home}/{action=Index}/{id?}") // 例如 /Application/Step2。
    .WithStaticAssets(); // .NET 9 靜態資源整合。
// 所有 MVC Action 仍須由 WorkflowGuardFilter 明確判斷，不會因知道 URL 就允許操作。

app.Run(); // 啟動網站並接受 HTTP/HTTPS 請求。

// ==========================================================
// 22. 共用 IP 分區方法
// ==========================================================
static RateLimitPartition<string> IpFixedWindow(HttpContext context, int permitLimit)
{
    IPAddress? address = context.Connection.RemoteIpAddress; // 取自連線（或可信代理修正後）的 IP。
    if (address?.IsIPv4MappedToIPv6 == true) address = address.MapToIPv4(); // 正規化 IPv4-mapped IP。
    string key = address?.ToString() ?? "unknown"; // 無法取得 IP 時共用受限分區。
    return RateLimitPartition.GetFixedWindowLimiter(key, _ => new FixedWindowRateLimiterOptions
    {
        PermitLimit = permitLimit, // 每個視窗允許次數。
        Window = TimeSpan.FromMinutes(1), // 一分鐘固定視窗。
        QueueLimit = 0, // 不排隊。
        QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
        AutoReplenishment = true // 每個視窗刷新額度。
    });
}

// ==========================================================
// 23. 流程守門元件（單檔可閱讀，可拆至 Filters / Services / Options）
// ==========================================================
namespace ApplicationSecurity
{
    // 所有設定都必須由真正的 Workflow Service 落實，並非 ASP.NET Core 自動執行。
    public sealed class ApplicationWorkflowSecurityOptions
    {
        [Range(1, 1440)] public int ExpirationMinutes { get; set; } = 30; // 流程閒置期限。
        [Range(1, 1440)] public int MaxLifetimeMinutes { get; set; } = 120; // 流程絕對期限。
        [Range(1, 10)] public int MaxValidationAttempts { get; set; } = 5; // 僅適用需要限制錯誤次數的敏感驗證。
        [Range(1, 10)] public int MaxActiveWorkflowsPerSession { get; set; } = 1; // 進行中申請數上限。
    }

    // 只能用在確認可匿名公開存取、且不會讀取他人申請資料的 Action。
    [AttributeUsage(AttributeTargets.Method, AllowMultiple = false, Inherited = true)]
    public sealed class PublicApplicationActionAttribute : Attribute { }

    // 1～9 表示需合法到達的申請 Step；10 表示已 Completed 的受保護結果頁。
    [AttributeUsage(AttributeTargets.Method, AllowMultiple = false, Inherited = true)]
    public sealed class RequireWorkflowStepAttribute(int step) : Attribute
    {
        public int Step { get; } = step is >= 1 and <= 10
            ? step : throw new ArgumentOutOfRangeException(nameof(step)); // 防止設定不存在的 Step。
    }

    // 流程存取資格是業務授權，不等於登入身分驗證。
    public interface IWorkflowAccessValidator
    {
        Task<bool> CanAccessAsync(HttpContext context, int requiredStep, CancellationToken cancellationToken);
        // 實作須從伺服器 Session 取得 ApplicationId + OwnerToken，查詢權威 DB/Redis，
        // 驗證 OwnerTokenHash、CurrentStep、Status、閒置/絕對期限、已驗證步驟。
        // Step10 須確認 Completed 且仍允許該流程持有人查看結果。
        // 驗證失敗、資料不存在或儲存服務故障都不得回傳 true。
    }

    // 安全佔位：不假裝知道既有系統的資料表、商業規則或 SOAP 服務。
    public sealed class DenyWorkflowAccessValidator : IWorkflowAccessValidator
    {
        public Task<bool> CanAccessAsync(HttpContext context, int requiredStep, CancellationToken cancellationToken)
            => Task.FromResult(false); // 未接入正式服務，一律拒絕受保護的 Action。
    }

    // Resource Filter 在 Model Binding 前檢核流程，且不依賴容易被修改的 URL Step 值。
    public sealed class WorkflowGuardFilter(IWorkflowAccessValidator validator) : IAsyncResourceFilter
    {
        public async Task OnResourceExecutionAsync(ResourceExecutingContext context, ResourceExecutionDelegate next)
        {
            var endpoint = context.HttpContext.GetEndpoint(); // 目前已選出的 MVC Endpoint。
            var publicAction = endpoint?.Metadata.GetMetadata<PublicApplicationActionAttribute>(); // 是否明確公開。
            var protectedStep = endpoint?.Metadata.GetMetadata<RequireWorkflowStepAttribute>(); // 此 Action 要求的合法階段。

            if (publicAction is not null && protectedStep is null)
            {
                await next(); // 只有被明確標記為公開的 Action 可以直接執行，仍受 CSRF/Rate Limit 保護。
                return;
            }

            if (protectedStep is null || publicAction is not null)
            {
                context.Result = new StatusCodeResult(StatusCodes.Status403Forbidden); // 未宣告或標記衝突，一律拒絕。
                return;
            }

            // 讀取權威資料、驗證目前匿名 Session 對該流程的持有資格及狀態。
            bool allowed = await validator.CanAccessAsync(
                context.HttpContext, protectedStep.Step, context.HttpContext.RequestAborted);

            if (!allowed)
            {
                context.Result = new StatusCodeResult(StatusCodes.Status403Forbidden); // 禁止跳步、逾期或他人流程。
                return;
            }

            await next(); // 進入 Model Binding 與 Controller。
            // 注意：此處的讀取檢核不代表有權更新資料；Service Layer 寫入時須原子重新驗證。
        }
    }
}

/*
===================================================================
接入原 MVC Controller 的必要方式（本段為示意，不是可直接送件的程式）
===================================================================

using ApplicationSecurity;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.Http.Timeouts;

[HttpGet, PublicApplicationAction]                          // 初始空白 Step1 頁面。
[HttpPost, PublicApplicationAction, EnableRateLimiting("StartApplication")]
                                                            // Step1 POST，伺服器驗證成功才建立申請。
[HttpGet, RequireWorkflowStep(2)]                            // 顯示 Step2，必須有合法流程。
[HttpPost, RequireWorkflowStep(2)]                           // 提交 Step2，Service 原子驗證/更新。
[HttpGet, RequireWorkflowStep(9)]                            // 顯示 Step9。
[HttpPost, RequireWorkflowStep(9), EnableRateLimiting("SubmitApplication"),
 RequestTimeout("SubmitApplication")]                       // Step9 最終送件。
[HttpGet, RequireWorkflowStep(10)]                           // Completed 的結果頁。

Home/Index、公開說明頁等也需要明確 [PublicApplicationAction]。
勿在任何會顯示個資或操作既有流程的 Action 隨意套用公開屬性。
未套用標記的 Action 回傳 403；本檔的預設 DenyWorkflowAccessValidator 永遠拒絕保護頁。
請將第 04 區的服務註冊換成公司既有 Workflow Service 的 Adapter。
完整資料放 Server；RedirectToAction(nameof(Step2)) 不帶任何個資。
Step1～8、Step9 的輸入需使用專用 ViewModel + ModelState + 商業規則。
最終送件須持久化 SubmissionId 及狀態；若後端逾時須查核是否完成。

===================================================================
appsettings.Development.json（範例；不需放正式憑證或個資）
===================================================================
{
  "AllowedHosts": "localhost;127.0.0.1;[::1]",
  "Workflow": {
    "ExpirationMinutes": 120,
    "MaxLifetimeMinutes": 480
  }
}
使用 Visual Studio HTTPS launch profile，並信任本機開發憑證。

===================================================================
appsettings.Production.json（範例；必須換成真實部署值）
===================================================================
{
  "AllowedHosts": "apply.company.example",
  "Security": {
    "ApplicationName": "Company.Apply",
    "KeyDirectory": "D:\\SecureKeys\\Company.Apply",
    "SingleInstanceSession": true,
    "TrustedProxies": []
  },
  "Workflow": {
    "ExpirationMinutes": 30,
    "MaxLifetimeMinutes": 120,
    "MaxValidationAttempts": 5,
    "MaxActiveWorkflowsPerSession": 1
  }
}
Security:SingleInstanceSession 只可在確定單一 IIS Worker、接受回收後 Session 遺失時設 true。
多機改用 Redis/SQL Server Session 與共用加密 Key Ring，並調整上方保護設定。
Staging 使用正式強度與各自的 Host、ApplicationName、KeyDirectory；不要共用正式資料。

===================================================================
Program.cs 之外的必要安全設定（不能省略）
===================================================================
- 後端 WCF/.svc、ASMX/.asmx 不開放公網；Firewall 只允許 MVC 主機連到指定後端。
- IIS 後端限制來源 IP；強制 HTTPS + Windows 服務帳號/Kerberos 或 mTLS 等獨立服務驗證。
- SOAP Client 只使用固定設定的 HTTPS Endpoint；禁止從 Request/QueryString 接收目標 URL。
- 保持伺服器憑證驗證；設定 Binding/Client timeout、訊息大小/ReaderQuotas，
  禁止不安全的 XML DTD/外部解析器，不盲目 retry 不具冪等性的送件。
- IIS Request Filtering 同步設定 maxAllowedContentLength、maxUrl、maxQueryString、
  禁止 TRACE/TRACK、移除支援的 Server Header、關閉 Directory Browse。
- 正式環境 IIS/WAF 限制公網入口、TLS、可信任代理；不允許外部繞過 WAF 存取 Origin。
- SQL 參數化；Razor 預設輸出編碼、不濫用 Html.Raw；檔案安全審查與隔離。
- Session/DB/Redis 最小權限、加密與資料逾期清除；勿記錄個資、Cookie、Token、SOAP 封包。
- DTO/ViewModel 最小化：避免把完整 WCF Response 或累積個資回傳瀏覽器。
- 若需證明申請人真實身分，另行使用 OTP/憑證等核身；匿名 Session 只代表流程持有資格。
- .csproj：NuGetAudit、EnableNETAnalyzers、CI/SCA/SAST；.NET 9 官方已停止支援，須列入升級計畫。
- 測試：缺/錯 CSRF、Step1 直跳 Step9 GET/POST、他人 ApplicationId、逾期、並行提交、
  重複送件、SOAP Timeout 後查核、CSP 違規、429、超大 Body、HTTP/不允許 Host、正式例外無詳細資訊。
===================================================================
*/
