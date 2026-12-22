package mail

import (
	"fmt"
	"strings"
	"time"
)

const sep = "\n\n----\n\n"

func subject(zh, en string) string { return "[secure-exchange] " + zh + " / " + en }

func Invitation(shareURL, senderName, message string, expires time.Time) (string, string) {
	zhNote, enNote := "", ""
	if message != "" {
		zhNote = "\n附言：\n" + message + "\n"
		enNote = "\nMessage:\n" + message + "\n"
	}
	ex := expires.UTC().Format("2006-01-02 15:04 UTC")
	return subject("您收到一份安全分享的檔案", "A file has been securely shared with you"),
		fmt.Sprintf("%s 與您分享了檔案。%s\n開啟連結後，請輸入寄到此信箱的驗證碼：\n%s\n\n此分享將於 %s 到期。", senderName, zhNote, shareURL, ex) +
			sep +
			fmt.Sprintf("%s has shared files with you.%s\nOpen the link and enter the verification code sent to this address:\n%s\n\nThis share expires at %s.", senderName, enNote, shareURL, ex)
}

// VendorShared tells a vendor account that files await it in its signed-in list; it carries no share token.
func VendorShared(listURL, senderName, message string, expires time.Time) (string, string) {
	zhNote, enNote := "", ""
	if message != "" {
		zhNote = "\n附言：\n" + message + "\n"
		enNote = "\nMessage:\n" + message + "\n"
	}
	ex := expires.UTC().Format("2006-01-02 15:04 UTC")
	return subject("您收到一份安全分享的檔案", "A file has been securely shared with you"),
		fmt.Sprintf("%s 與您分享了檔案。%s\n請登入您的廠商帳號查看：\n%s\n\n此分享將於 %s 到期。", senderName, zhNote, listURL, ex) +
			sep +
			fmt.Sprintf("%s has shared files with you.%s\nSign in to your vendor account to view them:\n%s\n\nThis share expires at %s.", senderName, enNote, listURL, ex)
}

func OTPCode(code string) (string, string) {
	return subject("您的驗證碼", "Your verification code"),
		fmt.Sprintf("您的驗證碼是：%s\n驗證碼 10 分鐘內有效，且只能使用一次。若這不是您的操作，請忽略此信。", code) +
			sep +
			fmt.Sprintf("Your verification code is: %s\nIt is valid for 10 minutes and can be used once. If you did not request it, ignore this email.", code)
}

func NotifyFirstOpen(recipient, shareURL string) (string, string) {
	return subject("收件人已開啟您的分享", "A recipient opened your share"),
		fmt.Sprintf("%s 已首次開啟您的分享：\n%s", recipient, shareURL) +
			sep +
			fmt.Sprintf("%s opened your share for the first time:\n%s", recipient, shareURL)
}

// TokenCreated tells a user that an API token now acts for them. name is the user's own text.
func TokenCreated(name, scopes string, expires time.Time, manageURL string) (string, string) {
	at := expires.UTC().Format("2006-01-02 15:04 UTC")
	return subject("您的帳號新增了 API token", "An API token was created for your account"),
		fmt.Sprintf("名稱：%s\n權限：%s\n到期：%s\n\n如果不是您本人建立的，請立即刪除並通知管理員：\n%s", name, scopes, at, manageURL) +
			sep +
			fmt.Sprintf("Name: %s\nPermissions: %s\nExpires: %s\n\nIf you did not create it, delete it now and tell your administrator:\n%s", name, scopes, at, manageURL)
}

// Alerts is the administrators' digest of unusual activity; lines are ready to show.
func Alerts(lines []string, url string) (string, string) {
	list := "- " + strings.Join(lines, "\n- ")
	return subject("偵測到異常活動", "Unusual activity detected"),
		fmt.Sprintf("系統在稽核紀錄中發現以下情況，請確認是否正常：\n%s\n\n查看與處理：\n%s", list, url) +
			sep +
			fmt.Sprintf("The audit log shows the activity below. Please check whether it is expected:\n%s\n\nReview it here:\n%s", list, url)
}

// MonthlyReport wraps the two ready-made texts of the administrators' monthly summary.
func MonthlyReport(month, zh, en, sharesURL, rulesURL string) (string, string) {
	return subject(month+" 使用報告", month+" usage report"),
		fmt.Sprintf("%s\n檢視所有分享：%s\n關閉每月報告：%s", zh, sharesURL, rulesURL) +
			sep +
			fmt.Sprintf("%s\nAll shares: %s\nTurn this monthly report off: %s", en, sharesURL, rulesURL)
}

// NewNetwork tells a staff member that their account was used from a network it had not been used from.
func NewNetwork(ip string, at time.Time, baseURL string) (string, string) {
	when := at.UTC().Format("2006-01-02 15:04 UTC")
	return subject("您的帳號從新的網路登入", "Your account was used from a new network"),
		fmt.Sprintf("時間：%s\nIP：%s\n\n如果是您本人，不需要做任何事。如果不是，請立即通知管理員停用您的帳號：\n%s", when, ip, baseURL) +
			sep +
			fmt.Sprintf("Time: %s\nIP: %s\n\nIf this was you, there is nothing to do. If not, ask your administrator to disable your account at once:\n%s", when, ip, baseURL)
}

// PasswordChanged tells an account's owner that its password was changed.
func PasswordChanged(baseURL string) (string, string) {
	return subject("您的密碼已變更", "Your password was changed"),
		fmt.Sprintf("您的帳號密碼剛才已變更，其他裝置已登出，API token 已刪除。\n\n如果不是您本人，請立即通知管理員停用您的帳號：\n%s", baseURL) +
			sep +
			fmt.Sprintf("The password of your account was just changed. Other devices were signed out and API tokens deleted.\n\nIf this was not you, ask your administrator to disable your account at once:\n%s", baseURL)
}

// Handover tells a staff member that a colleague's files, shares, requests, forms and vendors are now theirs.
func Handover(from string, files, shares, requests, forms, vendors, spaces int64, filesURL string) (string, string) {
	return subject("您接手了另一個帳號的資料", "You took over another account"),
		fmt.Sprintf("管理員已將 %s 的資料移交給您：檔案 %d 個、分享 %d 個、上傳請求 %d 個、表單 %d 個、廠商 %d 個、專案空間 %d 個。\n尚未到期的分享與上傳請求會繼續運作，通知改寄給您。請檢查並撤銷不再需要的項目：\n%s", from, files, shares, requests, forms, vendors, spaces, filesURL) +
			sep +
			fmt.Sprintf("An administrator gave you what belonged to %s: %d files, %d shares, %d upload requests, %d forms, %d vendors, %d shared spaces.\nShares and requests that have not expired keep working, and their notices now go to you. Please review them and revoke what is no longer needed:\n%s", from, files, shares, requests, forms, vendors, spaces, filesURL)
}

// WorkspaceAdded tells somebody they can now work in a shared space.
func WorkspaceAdded(name, by, url string, expires time.Time) (string, string) {
	name, by = oneLine(name), oneLine(by)
	ex := expires.UTC().Format("2006-01-02")
	return subject("您已加入一個專案空間", "You were added to a shared space"),
		fmt.Sprintf("%s 已將您加入專案空間「%s」。\n請登入您的帳號開啟：\n%s\n\n此空間將於 %s 結束。", by, name, url, ex) +
			sep +
			fmt.Sprintf("%s added you to the shared space \"%s\".\nSign in to your account to open it:\n%s\n\nThe space ends on %s.", by, name, url, ex)
}

// WorkspaceDigest lists the names of files new in a shared space; total may be more than names has.
func WorkspaceDigest(name string, names []string, total int, url string) (string, string) {
	name = oneLine(name)
	list, zhMore, enMore := "", "", ""
	for _, n := range names {
		list += "\n- " + oneLine(n)
	}
	if n := total - len(names); n > 0 {
		zhMore, enMore = fmt.Sprintf("\n另有 %d 個", n), fmt.Sprintf("\nand %d more", n)
	}
	return subject("專案空間有新檔案", "New files in a shared space"),
		fmt.Sprintf("專案空間「%s」有 %d 個新檔案：%s%s\n\n%s\n\n若不想收到此通知，可在空間頁面關閉。", name, total, list, zhMore, url) +
			sep +
			fmt.Sprintf("The shared space \"%s\" has %d new files:%s%s\n\n%s\n\nYou can turn this mail off on the space's page.", name, total, list, enMore, url)
}

// WorkspaceEnding reminds a manager that a shared space is about to end.
func WorkspaceEnding(name, url string, ends time.Time) (string, string) {
	name = oneLine(name)
	ex := ends.UTC().Format("2006-01-02 15:04 UTC")
	return subject("專案空間即將結束", "A shared space is about to end"),
		fmt.Sprintf("專案空間「%s」將於 %s 結束。結束後廠商立即無法進入，員工可再唯讀 30 天。\n如需繼續使用，請延後結束時間：\n%s", name, ex, url) +
			sep +
			fmt.Sprintf("The shared space \"%s\" ends on %s. Vendors then lose access at once; staff can read it for another 30 days.\nTo keep using it, set a later end date:\n%s", name, ex, url)
}

func NotifyDownload(recipient, fileName, shareURL string) (string, string) {
	return subject("收件人已下載檔案", "A recipient downloaded a file"),
		fmt.Sprintf("%s 已下載檔案「%s」：\n%s", recipient, fileName, shareURL) +
			sep +
			fmt.Sprintf("%s downloaded the file \"%s\":\n%s", recipient, fileName, shareURL)
}

func UploadInvitation(url, senderName, message string, expires time.Time) (string, string) {
	zhNote, enNote := "", ""
	if message != "" {
		zhNote = "\n附言：\n" + message + "\n"
		enNote = "\nMessage:\n" + message + "\n"
	}
	ex := expires.UTC().Format("2006-01-02 15:04 UTC")
	return subject("有人請您上傳檔案", "You have been asked to upload files"),
		fmt.Sprintf("%s 邀請您安全地上傳檔案。%s\n開啟連結後，請輸入寄到此信箱的驗證碼：\n%s\n\n此連結將於 %s 到期。", senderName, zhNote, url, ex) +
			sep +
			fmt.Sprintf("%s has asked you to upload files securely.%s\nOpen the link and enter the verification code sent to this address:\n%s\n\nThis link expires at %s.", senderName, enNote, url, ex)
}

// NotifyIntakeUpload tells the recipient of an upload (request owner or vendor-upload target) a file arrived;
// skipped means it was too large to virus-scan.
func NotifyIntakeUpload(uploader, fileName, requestURL string, skipped bool) (string, string) {
	zhNote, enNote := "", ""
	if skipped {
		zhNote = "\n注意：此檔案超過病毒掃描大小上限，未經掃描。"
		enNote = "\nNote: this file was not virus-scanned because it is over the scan size limit."
	}
	return subject("您收到一份上傳的檔案", "A file was uploaded for you"),
		fmt.Sprintf("%s 已上傳檔案「%s」。%s\n%s", uploader, fileName, zhNote, requestURL) +
			sep +
			fmt.Sprintf("%s uploaded the file \"%s\".%s\n%s", uploader, fileName, enNote, requestURL)
}

// NotifyInfected leaves the link line out when requestURL is empty (admins cannot open the owner's request).
func NotifyInfected(uploader, fileName, signature, requestURL string) (string, string) {
	link := ""
	if requestURL != "" {
		link = "\n" + requestURL
	}
	return subject("上傳的檔案含有病毒，已隔離", "An uploaded file was infected and quarantined"),
		fmt.Sprintf("%s 上傳的檔案「%s」偵測到病毒（%s），已隔離，無法下載。%s", uploader, fileName, signature, link) +
			sep +
			fmt.Sprintf("The file \"%s\" uploaded by %s contains a virus (%s). It was quarantined and cannot be downloaded.%s", fileName, uploader, signature, link)
}

func NotifyScanError(uploader, fileName, requestURL string) (string, string) {
	return subject("上傳的檔案無法掃描", "An uploaded file could not be scanned"),
		fmt.Sprintf("%s 上傳的檔案「%s」多次掃描失敗，已封鎖，無法下載。\n%s", uploader, fileName, requestURL) +
			sep +
			fmt.Sprintf("The file \"%s\" uploaded by %s could not be virus-scanned after several attempts. It is blocked and cannot be downloaded.\n%s", fileName, uploader, requestURL)
}

func VendorInvitation(url, inviterName string, expires time.Time) (string, string) {
	ex := expires.UTC().Format("2006-01-02 15:04 UTC")
	return subject("您受邀使用 secure-exchange 帳號", "You are invited to a secure-exchange account"),
		fmt.Sprintf("%s 為您建立了 secure-exchange 帳號。請開啟連結設定密碼與兩步驟驗證（TOTP）：\n%s\n\n此連結將於 %s 到期，且只能使用一次。", inviterName, url, ex) +
			sep +
			fmt.Sprintf("%s has created a secure-exchange account for you. Open the link to set your password and two-step verification (TOTP):\n%s\n\nThis link expires at %s and can be used once.", inviterName, url, ex)
}

func VendorApprovalNeeded(vendorEmail, creatorName, url string) (string, string) {
	return subject("廠商帳號待核准", "A vendor account needs approval"),
		fmt.Sprintf("%s 申請建立廠商帳號 %s，請核准或拒絕：\n%s", creatorName, vendorEmail, url) +
			sep +
			fmt.Sprintf("%s asked to create the vendor account %s. Approve or reject it:\n%s", creatorName, vendorEmail, url)
}

// RulesTightened tells a share owner which of their active shares a new site rule affects; each line is "<share URL> — <reason>".
func RulesTightened(lines []string) (string, string) {
	list := strings.Join(lines, "\n")
	return subject("網站規則已收緊，影響您的分享", "Site rules were tightened and affect your shares"),
		"管理員收緊了網站規則，以下分享受到影響：\n" + list +
			sep +
			"An administrator tightened the site rules. These shares are affected:\n" + list
}

// StaffInvitation invites a new staff member or admin to set a password (activation link, valid until expires).
func StaffInvitation(url, inviterName string, expires time.Time) (string, string) {
	ex := expires.UTC().Format("2006-01-02 15:04 UTC")
	return subject("您受邀使用 secure-exchange 帳號", "You are invited to a secure-exchange account"),
		fmt.Sprintf("%s 為您建立了 secure-exchange 員工帳號。請開啟連結設定密碼：\n%s\n\n此連結將於 %s 到期，且只能使用一次。", inviterName, url, ex) +
			sep +
			fmt.Sprintf("%s has created a secure-exchange staff account for you. Open the link to set your password:\n%s\n\nThis link expires at %s and can be used once.", inviterName, url, ex)
}

// oneLine drops CR, LF and other control characters from staff-entered text placed in a mail (a form title).
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r >= 0x80 && r < 0xa0 {
			return ' '
		}
		return r
	}, s)
}

// FormInvitation asks a listed respondent to fill in a form; the title is staff text, kept to one line.
func FormInvitation(url, senderName, title string, expires time.Time) (string, string) {
	title = oneLine(title)
	ex := expires.UTC().Format("2006-01-02 15:04 UTC")
	return subject("有人請您填寫表單", "You have been asked to fill in a form"),
		fmt.Sprintf("%s 邀請您填寫表單「%s」。\n開啟連結後，請輸入寄到此信箱的驗證碼：\n%s\n\n此表單將於 %s 截止。", senderName, title, url, ex) +
			sep +
			fmt.Sprintf("%s has asked you to fill in the form \"%s\".\nOpen the link and enter the verification code sent to this address:\n%s\n\nThe form closes at %s.", senderName, title, url, ex)
}

// NotifyFormResponse tells a form's owner a response arrived. It never carries the answers (spec §6.6).
func NotifyFormResponse(title, url string) (string, string) {
	title = oneLine(title)
	return subject("您的表單收到一份回覆", "Your form received a response"),
		fmt.Sprintf("表單「%s」收到一份新回覆：\n%s", title, url) +
			sep +
			fmt.Sprintf("The form \"%s\" received a new response:\n%s", title, url)
}

// NotifyFormDigest is the daily count of new responses to one form.
func NotifyFormDigest(title string, n int, url string) (string, string) {
	title = oneLine(title)
	return subject("表單每日回覆摘要", "Daily form responses"),
		fmt.Sprintf("表單「%s」過去一天收到 %d 份新回覆：\n%s", title, n, url) +
			sep +
			fmt.Sprintf("The form \"%s\" received %d new responses in the last day:\n%s", title, n, url)
}
