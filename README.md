# 資安架構基準說明 (`Program.cs` - 無登入匿名流程版)

本文件記錄 ASP.NET Core MVC **匿名九階段申請網站（無登入機制）** 於 `Program.cs` 中建立的**全域資安設定、防禦性限流、安全標頭與流程守門機制**。

> **重要前提**：
> * 本檔僅提供全域設定、Middleware Pipeline 與服務契約，**不包含**實際的九階段商業規則、資料庫交易或 WCF/ASMX 代理類別。
> * 本站**不含** Cookie Authentication、登入 FallbackPolicy、Role Authorization 或 CORS；未接入正式 `Workflow Service` 前，佔位驗證器（`DenyWorkflowAccessValidator`）會預設拒絕所有受保護頁面。
> * 原始範本標註為 ASP.NET Core 9（VS 2022），升級至 **.NET 10** 時請同步確認 `ForwardedHeadersOptions.KnownIPNetworks` 等 API 變更。

---

## 1. 系統架構與適用範圍

* **架構模式**：同源 Razor + jQuery MVC、Windows / IIS
* **流程範圍**：匿名九階段申請流程（`Step1` ～ `Step9`，`Step10` 為已完成結果頁）
* **後端整合**：透過伺服器端介接內部 SOAP（WCF / ASMX）
* **安全原則**：預設拒絕（Deny-by-default）。所有 MVC Action 皆須透過 `WorkflowGuardFilter` 明確宣告用途，否則一律回傳 `403`

---

## 2. 環境差異化參數（Debug vs. 嚴格模式）

僅當同時符合 **`#if DEBUG` 編譯** 且 **`ASPNETCORE_ENVIRONMENT=Development`** 時才會啟用放寬設定（`relaxedDevelopment = true`），其餘環境（含 Staging / Production / Release）一律套用嚴格政策：

| 參數項目 | 開發模式 (Debug + Dev) | 嚴格模式 (正式/測試) | 說明 |
| :--- | :---: | :---: | :--- |
| Session 閒置上限 | 120 分鐘 | 30 分鐘 | 非絕對流程期限 |
| 全域 IP 限流 (每分) | 1000 次 | 120 次 | 每個來源 IP 固定視窗 |
| 開始申請限流 (每分) | 100 次 | 5 次 | 套用於 Step1 POST (`StartApplication`) |
| 最終送件限流 (每分) | 100 次 | 3 次 | 套用於 Step9 POST (`SubmitApplication`) |
| 單程序全域並行上限 | 128 | 64 | 不排隊 (`QueueLimit = 0`) |
| Request Body 上限 | 50 MB | 10 MB | Kestrel、IIS 與 Form 同步限制 |
| 一般 / 送件逾時 | 120s / 180s | 30s / 60s | 逾時回傳 HTTP `504` |

---

## 3. 必備組態與部署設定 (`appsettings.json`)

**非開發環境缺少必要設定時，應用程式會在啟動階段直接拋出例外拒絕啟動。**

```json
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
```

#
##


# Security Architecture Baseline (`Program.cs` - Anonymous Workflow Edition)

This document outlines the **global security configurations, defensive rate limiting, security headers, and workflow guards** defined in `Program.cs` for this **anonymous 9-step application MVC website (without login)**.

> **Important Prerequisites**:
> * This file provides global settings, the middleware pipeline, and service contracts only. It does **not** contain actual 9-step business rules, database transactions, or WCF/ASMX proxy classes.
> * This site does **not** include Cookie Authentication, login `FallbackPolicy`, role authorization, or CORS. Until a production `Workflow Service` is wired up, the placeholder validator (`DenyWorkflowAccessValidator`) rejects all protected pages by default.
> * The template header references ASP.NET Core 9 (VS 2022). When upgrading to **.NET 10**, ensure API updates such as `ForwardedHeadersOptions.KnownIPNetworks` are applied[cite: 2].

---

## 1. Architecture & Scope

* **Architecture**: Same-origin Razor + jQuery MVC, Windows / IIS
* **Workflow Scope**: Anonymous 9-step application (`Step1`–`Step9`, with `Step10` as the completed result page)
* **Backend Integration**: Server-side integration with internal SOAP services (WCF / ASMX)
* **Security Principle**: Deny-by-default. Every MVC action must explicitly declare its usage via `WorkflowGuardFilter`, or it returns `403 Forbidden`[cite: 2]

---

## 2. Environment-Specific Parameters (Debug vs. Strict Mode)

Relaxed settings (`relaxedDevelopment = true`) are enabled **only** when compiled with `#if DEBUG` **and** running with `ASPNETCORE_ENVIRONMENT=Development`. All other environments (Staging / Production / Release) enforce strict policies[cite: 2]:

| Parameter | Dev Mode (Debug + Dev) | Strict Mode (Prod/Test) | Description |
| :--- | :---: | :---: | :--- |
| Session Idle Timeout | 120 min | 30 min | Not the absolute workflow lifetime |
| Global IP Rate Limit (per min) | 1000 req | 120 req | Fixed window per source IP |
| Start Application Limit (per min) | 100 req | 5 req | Applied to Step1 POST (`StartApplication`) |
| Submit Application Limit (per min) | 100 req | 3 req | Applied to Step9 POST (`SubmitApplication`) |
| Global Concurrency Limit | 128 | 64 | Per-process limit with no queueing (`QueueLimit = 0`) |
| Max Request Body Size | 50 MB | 10 MB | Synchronized across Kestrel, IIS, and FormOptions |
| General / Submit Timeout | 120s / 180s | 30s / 60s | Returns HTTP `504` on timeout[cite: 2] |

---

## 3. Required Configuration (`appsettings.json`)

**In non-development environments, the application throws an exception on startup if required settings are missing[cite: 2].**

```json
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
