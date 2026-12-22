# Secure Exchange: User Manual

[繁體中文](user-manual.md)

This manual explains how to send and receive files with the Secure Exchange system. For installation, configuration and maintenance, see the [Administrator Manual](admin-manual.en.md).

## Contents

- [Which kind of user are you?](#which-kind-of-user-are-you)
- **Part 1: Staff**
  - [1. Signing in and two-factor authentication](#1-signing-in-and-two-factor-authentication)
  - [2. My files](#2-my-files)
  - [3. Creating a share](#3-creating-a-share)
  - [4. Managing shares](#4-managing-shares)
  - [5. Upload requests: collecting files from outsiders](#5-upload-requests-collecting-files-from-outsiders)
  - [6. Vendor accounts](#6-vendor-accounts)
  - [7. Forms: surveys for outsiders](#7-forms-surveys-for-outsiders)
- **Part 2: External users**
  - [8. Receiving shared files (one-time share recipients)](#8-receiving-shared-files-one-time-share-recipients)
  - [9. Uploading files for an upload request](#9-uploading-files-for-an-upload-request)
  - [10. Using a vendor account](#10-using-a-vendor-account)
  - [11. Filling in a form](#11-filling-in-a-form)
- [12. FAQ](#12-faq)

## Which kind of user are you?

| Role | How you get in | Read |
|---|---|---|
| **Staff** (including administrators) | An account issued by your company; sign in with email and password | Part 1 |
| **One-time share recipient** | You received a share invitation email; open the link and verify with an emailed code | Section 8 |
| **Uploader** | You received an email asking you to upload files; verify with an emailed code | Section 9 |
| **Vendor** | An outside person you work with long-term, with their own account (password plus two-factor authentication) | Section 10 |
| **Form respondent** | You received a form invitation or a form link | Section 11 |

You can switch between **繁體中文** and **English** at the top right of the screen.

---

# Part 1: Staff

## 1. Signing in and two-factor authentication

### Signing in

1. Open the system URL, enter your **Email** and **Password**, and click "Log in".
2. If two-factor authentication is enabled, enter the 6-digit **code** from your authenticator app and click "Verify".
3. After signing in you land on "My files". Your session lasts 12 hours by default, after which you must sign in again; if you are signed out because of a timeout, signing back in returns you to the page you were on.

> Entering a wrong password or code too many times in a row blocks you temporarily (the screen shows "Too many attempts, try again later"). Wait a minute or two and try again.
>
> After entering your password you must complete the code step within 10 minutes, otherwise you have to sign in again.

### Signing in with a domain account

If your company has enabled domain sign-in (the login page shows a "Domain account" form), enter your domain account name (for example `jsmith` or `jsmith@corp.example`) in the "Username" field of the "Domain account" form and your domain password in the "Password" field, then click "Log in". Your account is created automatically the first time you sign in.

- Domain accounts do not use this system's two-factor authentication; use your domain's multi-factor authentication as your company requires.
- If you see "The domain server is temporarily unreachable. Try again later or use a local account", try again later.
- If you see "This domain account's email is already used by another domain account. Contact an administrator", tell an administrator.
- "Invalid email or password" means you should check your domain password; the same message appears when the account is disabled in the domain.
- To make sure the account is still valid, the system checks with the domain about every 15 minutes; if the account has been disabled or the domain is temporarily unreachable, you are signed out.

### Signing in with single sign-on

If your company has enabled single sign-on (the login page shows a "Sign in with Microsoft" button, separated from the form by "or"), click the button and sign in on your company's Microsoft sign-in screen (including any multi-factor authentication your company requires). You are then returned to the system and land on "My files". Your account is created automatically the first time you sign in.

- A single sign-on account is separate from local and domain accounts: even with the same email they do not share files, so always sign in the same way.
- Single sign-on accounts do not use this system's two-factor authentication; use Microsoft's multi-factor authentication as your company requires.
- Clicking "Log out" in this system only signs you out of this system, not out of Microsoft. On a shared computer, sign out of Microsoft separately.
- The session lasts as long as a normal sign-in (12 hours by default), after which you must sign in again.
- "Sign-in was cancelled" means you clicked cancel on the Microsoft screen or were refused; click the button again if you need to.
- If you see "Single sign-on failed, please try again", go back to the login page and click the button again; if it keeps happening, tell an administrator.
- If you see "The identity provider is temporarily unreachable. Try again later or use a local account", try again later, or sign in with a local account.
- If you see "This single sign-on account's email is already used by another single sign-on account. Contact an administrator", your email is already taken by another single sign-on account in the system; tell an administrator.
- If an administrator has disabled your account, you see "Single sign-on failed, please try again" and retrying does not help; contact an administrator.

### Activating your account (first time)

After an administrator creates your account, you receive an activation invitation email.

1. Open the link in the email. It is valid for 7 days and can be used once; if an administrator invites you again, the old link stops working.
2. Set a **password** (at least 12 characters) and enter it again to confirm.
3. If the system requires two-factor authentication, the page shows a QR code; scan it with an authenticator app and enter the 6-digit code (if you can't scan, type the key shown below the QR code into the app).
4. When done, you return to the login page; sign in with your email and new password.

If the page says the link is no longer valid, ask an administrator to invite you again.

### Two-factor authentication required at first login

If an administrator turns on "Require two-factor authentication for local staff and administrators" on the "Rules" page and you have not set it up yet, you go straight to the setup screen after entering your password and must finish it before you can use anything else. The steps are the same as in "Setting up two-factor authentication" below.

### Setting up two-factor authentication (strongly recommended)

1. On the "My files" page, click "Two-factor settings".
2. Click "Start setup" and scan the QR code with an authenticator app on your phone (for example Google Authenticator, Microsoft Authenticator or 1Password); if you can't scan, type in the key shown below the QR code.
3. Enter the 6-digit code shown in the app and click "Enable".
4. From then on, every sign-in requires a code.

> If you lose your phone or change devices, ask a system administrator to reset your two-factor authentication; after the reset, sign in with your password and set it up again.

### Changing your password

Go to "Settings" → "Change password" and enter your current password and a new one (at least 12 characters). Afterwards:

- Your other devices are signed out; this browser stays signed in.
- All your API tokens are deleted, so scripts using one need a new token.
- You are told by email. If it was not you who changed it, contact a system administrator at once.

If you sign in with a domain account or single sign-on, your organization manages the password and this option is not shown. If you have forgotten your current password, contact a system administrator.

### Log out

Click "Log out" at the top of the screen. Always log out on a shared computer.

## 2. My files

"My files" lists the files you uploaded, plus files others sent to you through upload requests or as vendors.

### Uploading files

- Drag files into the "Drop files here, or click to choose" area, or click it to choose files. You can select several at once.
- While uploading you can "Pause", "Resume" or "Cancel".
- **Resumable after a disconnection**: if the network drops or you close the tab, choose the same file again and the upload continues where it stopped instead of starting over.
- Files are always stored encrypted on the server.

### Columns in the file list

| Column | Description |
|---|---|
| Name | The file name. For files others uploaded to you, the source is shown below it: "Upload request" (click to open that request) or "Vendor upload: vendor email". |
| Size, Uploaded, SHA-256 | SHA-256 is a fingerprint of the file; use it to check whether two files are identical. |
| Preview | How ready the online preview is (see the table below). |
| Scan | Only for externally uploaded files; see [Scan status](#scan-status). |

**Preview status**

| Shown | Meaning |
|---|---|
| Processing | The server is generating the preview, usually a few seconds to a few minutes. |
| Ready | Can be viewed online, and can be put in a "view-only" share. |
| Not previewable | This file type cannot be viewed online (for example archives); it can only be shared with "Allow download". |
| Too large to preview | Exceeds the preview size limit set for the system. |
| Preview failed | Conversion failed (for example the file is corrupted). |

Formats that can be previewed online: PDF, Word/Excel/PowerPoint, OpenDocument, RTF, CSV, plain text and common source code, HTML; JPEG, PNG, GIF, WebP, BMP and TIFF images; MP4, MOV, M4V, MKV, WebM and AVI video.

### Scan status

Files that outside people (uploaders, vendors) send you are scanned for viruses first:

| Badge | What you can do |
|---|---|
| Scanning | Still waiting for the scan; the file cannot be downloaded, previewed or shared yet. The page updates itself. |
| No virus found | Works like any other file. |
| Infected | A virus was detected (its name is shown). The file is quarantined and cannot be downloaded, previewed or shared; you can only delete it. You and the administrators both receive a notification email. |
| Not scanned (too large) | Over the scan size limit and released without scanning. **Be especially careful**: open it only if you trust the source. |
| Scan failed | Could not be scanned after several attempts; blocked like an infected file. |

Files you upload yourself are not scanned and show no badge.

### Uploading a new version

When a file changes, there is no need to share it again:

1. In "My files", click "Versions…" on the file and drop the new file there. Its name may differ.
2. Once uploaded, it becomes the current version. Every share that is **not revoked** now serves it, and the links stay the same.

- Recipients are not mailed. They see the new version the next time they load the page, and can no longer open the old one (except copies they downloaded).
- On a view-only share, the new version can be viewed once its preview is ready (usually seconds to minutes). A file type that cannot be previewed is refused.
- If the share asks recipients to agree to a text first, they must confirm once more.
- Under "Versions…" you can download or delete earlier versions, or click "Make current" to go back. Earlier versions cannot be put on a new share.
- Earlier versions count towards your storage. If the administrator set a retention period, an earlier version is deleted that many days after it was replaced.
- If the replacement is refused, the file you uploaded stays in the list as a separate file.

### Downloading and deleting

- Click "Download" to get the original file. Downloading your own files adds no marks.
- Click "Delete" and confirm to delete a file, together with its earlier versions if it has any. If the file is in a share, recipients can no longer see it (the share shows "(deleted)").

## 3. Creating a share

A share lets you hand files safely to people outside your company. Recipients do not need an account; they prove their identity with an emailed code. You can also share with vendors who already have an account.

### Steps

1. In "My files", tick the files to share (up to 100) and click "Create share (N selected)".
2. Fill in the dialog:

| Field | Description |
|---|---|
| Recipients | Recipients' emails, one per line or separated by commas. |
| Vendors | If there are active vendor accounts, tick them in the list, or search by name, email or organisation in "Filter vendors". Recipients and vendors together may number at most 50, and at least one is required. |
| Allow download | Ticked: recipients can download the files. Unticked: **view-only**; recipients can only watch in the browser and cannot download. |
| Watermark | When ticked, every page and video segment the recipient sees carries semi-transparent text: tracking code, time, IP and the recipient's email. If download is allowed, downloaded files are watermarked too (see the notes below). |
| Expires at | From 1 hour up to the maximum set by the administrator; the default is also set by the administrator. The link stops working automatically after that. |
| Max views (optional) | Optional. Each completed verification by a recipient counts as one view. |
| Allowed IPs/CIDRs (optional, one per line) | Optional. Access is allowed only from these network locations, for example a partner company's fixed IP. |
| Message (optional) | Optional; shown in the invitation email and on the recipient page (up to 2000 characters). |
| Recipients must read and agree to a text first | Optional. Tick it and enter the text (for example a confidentiality note; up to 2000 characters, cannot be changed later). Until recipients agree they see no files, not even their names. |

3. Click "Create". Each email recipient receives an invitation email; vendors receive a notification email and should sign in and look under "Shared with me".

### Notices that may appear in the dialog

| Notice | Meaning and what to do |
|---|---|
| Some selected files are not ready for preview; a view-only share may be rejected | Files whose preview is not ready cannot go in a view-only share. Wait for the preview to finish, or allow download instead. |
| With the watermark on, recipients receive these Office files as watermarked PDFs: | For Word, Excel, PowerPoint and similar files with "Allow download" plus "Watermark", recipients download a watermarked PDF. If they need the editable original, turn the watermark off. |
| These files cannot be fully trace-marked, so a leaked copy can only be traced through the download log: | If these files leak, they can only be traced through the download records; nothing in the file itself shows who leaked it. |
| These files get no embedded mark; only the downloader and the file fingerprint are recorded: | For example video and archives. The system still records who downloaded which version. |
| The administrator blocks sharing these files for download with a watermark. Turn off download or the watermark, or remove them: | The administrator has set that files that cannot be marked may not be released this way. Turn off download or the watermark, or remove these files. |

### Options set by the administrator

Administrators can enforce some options for everyone. Enforced options are greyed out in the dialog and cannot be changed, and are labelled "Set by administrator":

- When the administrator forbids downloads, "Allow download" is unticked and locked, and every share is view-only; a share containing files that cannot be previewed online then cannot be created.
- When the administrator requires a watermark on everything, "Watermark" is ticked and locked.

Error messages that may appear when creating a share:

| Message | Meaning and what to do |
|---|---|
| Download is disabled by the administrator | Shares that allow download cannot be created right now; make the share view-only. |
| The administrator requires a watermark | Tick "Watermark". |
| A recipient's email domain is not allowed / A selected vendor's email domain is not allowed | The administrator restricts which email domains can be shared with; use allowed recipients instead. |
| The selected files exceed the maximum share size | The total size of the files in one share is over the administrator's limit; split them into several shares. |
| Expiry must be between 1 hour and the maximum allowed from now | The expiry is later than the maximum number of days the administrator allows. |
| Some files cannot be previewed online; allow download instead | These files cannot be previewed, and if download cannot be allowed right now they cannot be shared; contact an administrator. |

When an administrator tightens the rules (forbidding downloads, requiring watermarks, restricting email domains), **shares you already created are affected immediately**, and you receive a summary email listing the affected shares. For example, after downloads are forbidden, a share that allowed download becomes view-only. Downloading your own files is not affected.

Also, if you see "File is too large" or "Storage is full" when uploading, you have exceeded the administrator's per-file size limit or your storage quota; delete files you no longer need, or contact an administrator. The administrator may also set a retention period: files are deleted automatically once every share and upload request containing them has ended for longer than that many days. Files that were never shared are not deleted automatically.

### Download tracking

Every download by a recipient produces a tracking code (for example `SX-ABCD123456`). Depending on the file type, the system embeds the code in the file (PDF metadata, an invisible watermark in images, document properties in Office files, and so on). If a file leaks, an administrator can use "Leak tracing" to find out which recipient downloaded it, when, and from which IP.

## 4. Managing shares

Click "My shares" at the top to see all your shares, with creation time, expiry, number of files, number of recipients, views and status (Active / Expired / Revoked). Click a share to open "Share details":

- **Settings**: allow download, watermark, expiry, view limit, IP restriction. If an administrator rule has forced one of these (download ban, always watermark), the details page shows the value actually in effect and notes "Changed by an administrator rule".
- **Files**: the files in the share.
- **Recipients**: when each recipient first opened the share and last accessed it. Vendor recipients carry a "Vendor" badge.
- **Confirmations** (when the share asks for agreement first): the list shows when each recipient confirmed. "Export confirmations (CSV)" has the recipient, time (UTC), IP, browser, the files at that time and the text agreed to; people who have not confirmed are listed too. After you add a file to the share, recipients must confirm once more.
- **Add recipients**: add email recipients or vendors to a share that has not expired; they receive their own invitation emails.
- **Edit**: change the expiry, the view limit and the files in the share (add, remove or replace). The link and the recipients stay the same and nobody is emailed; recipients see the change the next time they load the page, and a removed file can no longer be opened at once. Extending an expired share makes its original link work again; a revoked share cannot be edited. Views already used are not reset.
- **Revoke** (a single recipient): cancels only that recipient's access.
- **Revoke entire share**: all recipients lose access immediately, and anyone currently viewing is disconnected.
- **Activity history**: the share's access history (latest 200 entries): who opened, viewed or downloaded which file, and when.

**Notification emails**: you receive an email the first time each recipient opens a share and the first time they download each file; later repeated opens and downloads send no more email. You can turn these notifications off in "Settings"; see "Notification settings" below.

### Notification settings

Click "Settings" at the top (`/settings`). In the "Email notifications" section you choose which notification emails you receive, with three switches:

- **When a recipient opens my share for the first time**
- **When a recipient downloads my files**
- **When someone uploads to my upload request** (this also covers files vendors upload to you, including the upload alert for "Not scanned (too large)" files)

Virus alerts and scan-error emails are **always sent** and cannot be turned off. The Settings page also has a link to "Two-factor authentication".

### Sending a secure link from Outlook

If your administrator provides the Outlook add-in, you can replace attachments with a secure link while writing a message:

1. Add the recipients and attachments, then click "Send as secure link". A pane opens on the right.
2. The first time, click "Create a token", make one with the permissions `files:read`, `files:write` and `shares:write`, and paste it.
3. Tick the attachments to replace. You can also choose files directly, which suits files over the mail size limit. Then choose how many days the link is valid.
4. Put the cursor where the link should appear and click "Replace with link". The add-in uploads the files, inserts the link and removes the attachments. Selected text is replaced.
5. Check the message and send it as usual.

- Only the recipients at the moment you click can open the link. Add anyone else under "My shares".
- For a group mailbox or distribution list, the code goes to the group's address, and that address must be entered when opening the link.
- The files and the share are the same as those made on the website, and can be changed or revoked under "My shares". The share exists even if you never send the message.

### API tokens and the sxcli command-line tool

If your administrator allows it, a script (a nightly backup, say) can upload, download or share files as you, without knowing your password.

1. Under "Settings → API tokens", enter a name, tick the permissions it needs and the number of days, and click "Create token".
2. Copy the token (it starts with `sxp_`) at once; it is not shown again. You are notified by email; if you did not create it, delete it immediately and tell your administrator.
3. Delete it on the same page when it is no longer needed; scripts using it stop working at once. The page also shows when and from which IP each token was last used.

Download `sxcli` from [Releases](https://github.com/tntrock/secure-exchange/releases) (Windows, macOS, Linux), or install it with `go install github.com/tntrock/secure-exchange/cmd/sxcli@latest`:

```sh
sxcli login https://files.example.com        # paste the token; kept in a file only you can read
sxcli upload report.pdf                      # resumes by itself after a broken connection; prints the file ID
sxcli download report.pdf                    # downloads and checks the SHA-256
sxcli share -to bob@example.com -days 3 report.pdf
sxcli help                                   # every command
```

In scheduled jobs or CI, set `SXCLI_URL` and `SXCLI_TOKEN` instead. Other programs can call the API directly with the header `Authorization: Bearer sxp_…`.

## 5. Upload requests: collecting files from outsiders

An upload request lets people without an account send files to you, for example when you ask a customer for documents.

### Creating a request

1. Click "Requests" at the top.
2. Under "New request", fill in:

| Field | Description |
|---|---|
| Uploaders | Emails allowed to upload, one per line or comma-separated, up to 50. Only these people can use the link. |
| Expires on | Valid until the end of that day, at most the system's maximum share lifetime. |
| Max files, Max total size (GB) | Limits for the whole request, shared by all uploaders. |
| Allowed extensions | Optional, for example `pdf, docx`. Empty means no restriction. The upload page shows the intersection of this list and the administrator's site-wide rule; if the two have nothing in common, the upload page says no file types are accepted right now. |
| Message to uploaders (optional) | Optional; shown in the invitation email and on the upload page. |

3. Click "Create request". Each uploader receives an invitation email.

### Viewing and revoking

- "My requests" lists all requests with their status (Active / Expired / Revoked) and the number and size of files received.
- Open a request to see the **upload link** (click "Copy link" to forward it yourself), when each uploader first opened it and last accessed it, and every uploaded file with its scan status.
- "Revoke request" makes the link stop working immediately. Files already uploaded stay in your "My files".
- You receive a notification email for each file whose scan finishes. In "My files" these files show "Upload request" as their source.

## 6. Vendor accounts

Vendor accounts are for outside people you work with **often**. Unlike a one-time share, a vendor has their own account (password plus mandatory two-factor authentication), can see everything shared with them under "Shared with me", and can upload files directly to you.

### Creating a vendor account

1. Click "Vendors" at the top.
2. Under "New vendor account", fill in the email, display name, organisation (optional; you can pick an existing one) and expiry date (from tomorrow up to three years away; the default is one year from now).
3. Click "Create and invite".

Depending on system settings, the result may be:

- **Direct invitation**: the vendor receives the invitation email immediately and the status is "Invited".
- **Pending approval**: an administrator must approve before the invitation is sent, and the status is "Pending approval".
- **You do not have permission to do that**: the system is set so that only administrators can create vendors; contact an administrator.

### Vendor status

| Status | Meaning |
|---|---|
| Pending approval | Waiting for administrator approval. |
| Rejected | An administrator rejected the request. |
| Invited | The invitation has been sent; the vendor has not activated the account yet. |
| Active | The vendor has activated the account and can sign in. |
| Disabled | Disabled; cannot sign in, and any signed-in sessions end immediately. |
| Expired | Past the expiry date; cannot sign in. |

### Managing vendors

The creator and administrators can do the following to a vendor:

- **Disable / Enable**: temporarily turn the account off or back on.
- **Reinvite**: when the status is "Invited", send a fresh invitation; the old invitation link stops working at once. Use this when the vendor did not get the email or the link expired (invitations are valid for 7 days).
- **Change expiry**: lengthen or shorten the account's lifetime; this is also how you extend an account that has already expired.

"Pending approval" and "Rejected" vendors have no actions; **Enable** appears only for "Disabled" vendors. For a rejected vendor, the email can be added as a vendor again (a new request).

### Sharing with vendors and receiving vendor uploads

- Any staff member can share files with any "Active" vendor (see [Creating a share](#3-creating-a-share)).
- Vendors can upload files directly to **staff who have shared with them** or **the staff member who created their account**. Received files appear in your "My files" marked "Vendor upload: vendor email" and are virus-scanned.

### Shared spaces: working on files with vendors

For longer work together, a shared space saves sending shares back and forth: everyone in it sees the same files, and vendors can upload directly. Click "Shared spaces" at the top; if it is not there, your administrator has not enabled it.

1. Click "New space" and enter a name, a description and when it **ends** (required; it can be extended later, up to the administrator's limit).
2. Decide on "Viewers may download" and "Watermark for vendors and viewers".
3. Under "People", enter the email address of a colleague or vendor and choose a role; they are told by mail. People from outside need a vendor account first.

| Role | What they can do |
|---|---|
| Manager | Add and remove people, change settings, end the space, delete any file. Staff only. |
| Member | View, download, upload and tag files, and delete what they uploaded. |
| Viewer | View only; downloads depend on the space's settings. |

- **Uploading:** every file is virus-scanned before others can open it. "Copy one of my files…" puts a copy in the space; the two are independent afterwards. Files count towards the quota of the person who created the space.
- **Updating a file:** click "Versions…" on the file and upload the new one; earlier versions are kept. If you uploaded a file with the same name, click "Make it a new version".
- **Finding files:** search by name, uploader or tag, and sort the list.
- **Mail:** when others add files you get one summary a day at most; untick it on the space's page.
- **Who sees what:** everyone in the space sees all files. Vendors see the names of staff and the company names of other vendors, but not the names of other vendors' people, nor anyone's email address. If one vendor must not see something, open a separate space.
- **The end:** managers are reminded 7 days before. Vendors then lose access at once and staff can read it for another 30 days. A manager can bring it back with a later end date under "Settings", or delete the whole space.

## 7. Forms: surveys for outsiders

Forms let you collect answers from people outside the company, such as vendor questionnaires or satisfaction surveys. Responses go straight into the system, encrypted, without passing through email or a third-party form service.

### Creating a form

1. Click "Forms" at the top, then "New form".
2. Enter a title and description, and choose **who can answer**:

| Who answers | Description |
|---|---|
| Listed people (email code) | Enter the respondents' email addresses (up to 200). Each receives an invitation, opens the link and verifies with an emailed code; each can answer once. You know who sent each response. |
| Anyone with the link | No verification, for widely distributed surveys. Responses are not tied to a person. The administrator decides whether these are allowed and whether they may have file questions. |

3. Set **Open until** (the closing date), **Maximum responses** and **Notify me** (on each response, a daily summary, or never; public forms default to the daily summary).
4. Add questions. Types: short text, long text, single choice, multiple choice, number, date, email and file upload. Each question can be required and can have help text. A file question can limit the number of files, size per file and extensions (no wider than the administrator's external upload rules).
5. Click "Create form".

> Once anyone has answered, the questions can no longer change (old responses would no longer match them). The title, description, closing date, maximum responses and notification can still change, and you can add people to the list. To change the questions, click "Copy" and send out the new form.

### Viewing results

Open a form to see:

- **The form link**: click "Copy link" to forward it yourself.
- **Respondents** (listed forms): whether each has opened and answered.
- **Summary**: how many answered each question; counts per option for choice questions; minimum, maximum and mean for number questions.
- **Responses**: when each was sent and by whom; click "View" for the full answers. Attachments can be downloaded once the virus scan finds them clean; "Save to my files" puts an attachment in "My files", where you can share it like any other file.
- **Export CSV**: download every response. A value starting with `=`, `+`, `-` or `@` gets a leading `'` so Excel does not run it as a formula.

Other actions: "Close form" stops responses at once; deleting a single response lets that listed person answer again; "Delete form" removes the form with all responses and every attachment not saved to "My files".

### Security notes

- Responses come from outside: the system always shows them as plain text and never runs code or links in them.
- Notification emails only say that a response arrived; they never contain the answers. Read them in the system.
- The system never sends email to an address a respondent typed in.

---

# Part 2: External users

## 8. Receiving shared files (one-time share recipients)

1. You receive an invitation email saying someone shared files with you, containing the share link.
2. Open the link, enter **the email address the invitation was sent to**, and click "Send code".
3. Check your inbox, enter the 6-digit code and click "Verify".
   - The code is valid for 10 minutes, can be used once, and allows at most 5 attempts.
   - The screen always says "If you are on the recipient list, a code has been sent"; if no email arrives, check that the address is correct, or look in your spam folder.
4. If the sender asks you to agree to a text first, read it, tick "I have read this and agree" and click "Confirm and show the files". Your email, IP address and the time are recorded, and the sender can export them.
5. After verification you see the list of shared files; verification lasts 1 hour, after which you must verify again.
   - **View**: watch in the browser, with page turning and zoom.
   - **Download**: shown only if the sender allows downloads.
   - Files that cannot be previewed online do not show "View".
   - When a download is refused you may see: "This file can't be downloaded with a tracking mark. Ask the sender for another format.", "This share is view-only.", "This file was blocked by the virus scan.", "This file could not be virus-scanned and is blocked.", "This file can't be opened here."

Things to know:

- Files may carry a watermark showing your email, the time, your IP and a tracking code. Downloaded files may also have the tracking code embedded, so do not pass them on freely.
- If you see "This share has expired or been revoked", "This share has reached its view limit", "Access from your network location is not allowed" or "Your email domain is not allowed to access this share", contact the person who shared with you; the last two are caused by the administrator's access policy (network location or email domain restrictions), not by a problem with your account.
- If a file shows "This file is currently unavailable (download is disabled by the administrator)", the administrator has stopped allowing downloads and this file cannot be viewed online. Contact the person who shared with you.
- If you see "The file is still being prepared or scanned, please try again shortly", the watermarked version is still being generated; wait a few minutes before downloading.
- When you are done, click "Leave".

## 9. Uploading files for an upload request

1. You receive an invitation email asking you to upload files.
2. Open the link, enter the email address the email was sent to, click "Send code", then enter the 6-digit code from the email and click "Verify".
3. The page shows the limits: allowed file types, how many more files you can upload, and the space left.
4. Drag files into the upload area, or click to choose files. You can pause and resume; after a disconnection, choose the same file again and the upload continues where it stopped.
5. "Your uploaded files" lists the files you have uploaded. You can see only your own files, not other uploaders' files.

Common messages:

| Message | Cause |
|---|---|
| This file type is not allowed | The extension is not on the allowed list (it may come from this request or from the administrator's site-wide rule). |
| File is too large | The file exceeds the per-file size limit set by this request or by the administrator. |
| The recipient's storage is full | The staff member receiving the files has used up their storage quota; contact them. |
| Access from your network location is not allowed | The administrator allows external users to connect only from certain networks; use an allowed network or contact the other party. |
| The file limit for this request has been reached | The request's file count is full. |
| Not enough space left for this file | The file is larger than the remaining space. |
| This upload request has expired or been revoked | Contact the person who asked you to upload. |
| This request does not accept any file types right now. Contact the requester. | The request currently has no file types that can be uploaded, so nothing can be uploaded. |

Uploaded files are virus-scanned, and the other party can open them only after they are confirmed clean.

## 10. Using a vendor account

### Activating your account (first time)

1. You receive an invitation email to activate your account; the link is valid for 7 days and can be used once.
2. Open the link; the page shows your account email and a QR code.
3. Scan the QR code with an authenticator app on your phone (for example Google Authenticator or Microsoft Authenticator); if you can't scan, type in the key shown below the QR code.
4. Set a **password** (at least 12 characters) and enter it again to confirm.
5. Enter the 6-digit code shown in the authenticator app and click "Activate account".
6. When you see "Your account is active", **wait for the authenticator app to move to the next code**, then sign in on the login page. The code you just used cannot be reused.

If the page says "This invitation is no longer valid", the link has been used, has expired, or has been replaced by a newer invitation; ask whoever invited you to invite you again.

### Login

On the login page, enter your email and password, then the 6-digit code from your authenticator app. Vendor accounts must use two-factor authentication. Once signed in, you can replace your password with "Change password" in the top menu.

### Shared with me

After you sign in you land on "Shared with me", which lists everything shared with you: who shared it, the message, the expiry and the number of files. Click "Open" to see the files; you can view them online and, if downloads are allowed, download them. The administrator's access policy also applies to vendors: if you sign in from a network the administrator has not allowed, the system shows the same "Invalid email or password" message as for a wrong password (it does not mention the network restriction); use an allowed network or contact an administrator. You may also be unable to open shares, or see "This file is currently unavailable (download is disabled by the administrator)". As with one-time shares, files may carry a watermark with your email and a tracking code.

### Uploading files to staff

1. Click "Upload" at the top.
2. In "Recipient", choose who to send to. The list contains only staff who have shared files with you or who created your account; if the list is empty, ask them to share a file with you first.
3. After choosing a recipient, drag files into the upload area. Uploads can be paused and resumed.
   - You may see "This file type is not allowed", "File is too large" or "The recipient's storage is full", for the same reasons as in the common messages under [Uploading files for an upload request](#9-uploading-files-for-an-upload-request).
4. "Your uploads" lists the files you have sent and their recipients. Uploaded files are virus-scanned.

### Shared spaces (vendors)

When staff add you to a shared space, "Shared spaces" appears at the top. Everyone in a space works on the same files: you can view them, download or upload depending on your role, and delete what you uploaded. Staff see your name, company and email address; other vendors see only your company name; files you open or download may carry a watermark with your email. Once the space has ended you can no longer open it, so deal with files you need before then.

### Account expiry or deactivation

Accounts have an expiry date. Once expired or disabled, you cannot sign in, and sessions in use end immediately. To extend the account, contact the staff member who created it.

## 11. Filling in a form

1. Open the form link you received.
   - For a **listed** form: enter the email address the invitation was sent to, click "Send code", then enter the 6-digit code from the email and click "Continue".
   - For a **public** form: start answering right away.
2. Answer the questions; those marked `*` are required. For file questions, drop files on the upload area or click to choose them; click "Remove" to take one back.
3. Click "Send". When you see "Thank you, your answers were received." you are done. A listed form can be answered once per person.

Common messages:

| Message | Cause |
|---|---|
| This form is closed | The closing date has passed, or the owner closed it. |
| This form takes no more responses | The response limit was reached. |
| You have already answered this form. | A listed form takes one response per person. To change it, contact the owner. |
| Please check your answer | An answer has the wrong format (for example text in a number question); the question is named in brackets. |
| Too many attempts, please wait a while | Too many submissions in a short time. |
| This form cannot be opened from your network | The administrator only allows external users from certain networks. |

Uploaded attachments are virus-scanned.

---

## 12. FAQ

**Q: I did not receive the invitation email or the code?**
Check your spam folder first. Code emails usually arrive within a minute. If there is still nothing, make sure the email you entered is exactly the address the invitation was sent to.

**Q: What if the connection drops halfway through an upload?**
Reopen the page and choose the same file; the system continues from where it stopped. For vendor uploads, choose the same recipient.

**Q: Why did the recipient get a PDF instead of a Word file?**
The share had both "Allow download" and "Watermark" turned on, so the system converts Office files into watermarked PDFs. If they need the original, turn the watermark off and share again.

**Q: A file from an outside person keeps showing "Scanning"?**
The antivirus service needs a few minutes to download its virus signatures after it starts. If it is still not done after half an hour, tell a system administrator.

**Q: I lost my phone and cannot get codes?**
Contact a system administrator for help.

**Q: Can a screenshot be traced?**
A screenshot carries no embedded mark, but the visible watermark on the screen contains the tracking code, which an administrator can use to look it up manually.
