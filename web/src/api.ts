export type SpaceRole = "manager" | "member" | "viewer";
export interface SpaceReq { name: string; description: string; allow_download: boolean; watermark: boolean; expires_at: string }
export interface SpaceInfo extends SpaceReq { id: string; created_at: string; role: SpaceRole; ended: boolean; files: number; notify: boolean }
export interface SpaceOverview { id: string; name: string; owner_email: string; staff: number; vendors: number; files: number; bytes: number; expires_at: string; ended: boolean }
export interface SpaceList { workspaces: SpaceInfo[]; can_create: boolean; max_days?: number }
export interface SpacePerson { id: string; name: string; email?: string; vendor: boolean; role: SpaceRole; owner: boolean; active: boolean }
export interface SpaceDetail { workspace: SpaceInfo; members: SpacePerson[]; me: string; can_write: boolean; can_manage: boolean; can_download: boolean; marked: boolean }
export interface SpaceFile {
  id: string; name: string; size: number; created_at: string; tags: string[]; version: number; versions: number;
  scan_status: ScanStatus; preview_kind: string; preview_status: FileInfo["preview_status"]; uploader: string; mine: boolean; current: boolean;
}
export interface Me { id: string; email: string; display_name: string; role: string; totp_enabled: boolean; auth_source?: string; version?: string; workspaces?: boolean }
export type MarkMethod = "pdf_pages" | "pdf_meta" | "image_visible" | "image_invisible" | "ooxml_meta" | "odf_meta" | "none";
export type ScanStatus = "none" | "pending" | "clean" | "infected" | "skipped" | "error";
export interface FileInfo { id: string; name: string; content_type: string; size: number; sha256: string; created_at: string; preview_status: "pending" | "ready" | "failed" | "unsupported" | "too_large"; preview_kind: string; scan_status: ScanStatus; scan_result: string | null; request_id: string | null; vendor_email: string | null; mark: { watermark: MarkMethod; plain: MarkMethod; degraded: boolean }; version?: number; versions?: number }
export interface FileVersion { id: string; version: number; name: string; size: number; created_at: string; current: boolean }

export interface ShareReq {
  file_ids: string[]; emails: string[]; vendor_ids?: string[]; allow_download: boolean; watermark: boolean;
  expires_at: string; max_views: number | null; ip_allow: string[]; message: string; ack_text?: string;
}
export interface ShareSummary {
  id: string; created_at: string; expires_at: string; revoked: boolean; expired: boolean;
  file_count: number; recipient_count: number; view_count: number; max_views: number | null;
}
export interface Recipient { id: string; email: string; revoked: boolean; vendor?: boolean; first_opened_at: string | null; last_access_at: string | null; acked_at?: string | null }
export interface ShareDetailInfo {
  id: string; message: string; allow_download: boolean; watermark: boolean; expires_at: string; max_views: number | null;
  view_count: number; ip_allow: string[]; revoked: boolean; expired: boolean; created_at: string;
  files: { id: string; name: string; size: number; deleted: boolean }[];
  recipients: Recipient[];
  owner_email?: string;
  ack_text?: string;
  forced?: ("download" | "watermark")[];
}

export type VendorStatus = "pending" | "rejected" | "disabled" | "expired" | "invited" | "active";
export interface VendorInfo {
  id: string; email: string; display_name: string; org: string; status: VendorStatus;
  expires_at: string; created_by_name: string; created_at: string; can_manage: boolean;
}
export interface VendorReq { email: string; display_name: string; org: string; expires_at: string }

export interface RecipientLanding { owner_name: string; message: string; expires_at: string }
export interface RecipientFiles {
  message: string; expires_at: string; allow_download: boolean; watermark: boolean;
  download_forbidden?: boolean;
  ack_text?: string; // to agree to first; files is empty until then
  files: { id: string; name: string; size: number; available: boolean; mark_pending?: boolean; previewable?: boolean }[];
}

export interface VendorShareSummary { id: string; owner_name: string; message: string; expires_at: string; file_count: number; allow_download: boolean; watermark: boolean }
export interface VendorTarget { id: string; name: string; email: string }
export interface VendorUploadInfo { id: string; name: string; size: number; recipient_name: string; created_at: string }

export interface UploadRequest {
  id: string; created_at: string; expires_at: string; revoked: boolean; expired: boolean;
  file_count: number; total_bytes: number; max_files: number; max_total_bytes: number; uploader_count: number;
}
export interface UploadRequestDetail extends UploadRequest {
  owner_email?: string;
  url: string; message: string; allowed_exts: string[];
  uploaders: { id: string; email: string; first_opened_at: string | null; last_access_at: string | null }[];
  files: { id: string; name: string; size: number; uploader_email: string; created_at: string; scan_status: ScanStatus; scan_result: string | null; deleted: boolean }[];
}
export interface RequestReq {
  emails: string[]; expires_at: string; max_files: number; max_total_bytes: number; allowed_exts: string[]; message: string;
}
export interface IntakeLanding { owner_name: string; message: string; expires_at: string; max_files: number; max_total_bytes: number; allowed_exts: string[]; none_allowed?: boolean }
export interface IntakeFiles { files: { id: string; name: string; size: number; created_at: string }[]; files_left: number; bytes_left: number }

export interface Rules {
  force_watermark: boolean; forbid_download: boolean; share_max_days: number; share_default_days: number; retention_days: number;
  max_file_bytes: number; max_share_bytes: number; upload_max_bytes: number; quota_bytes: number;
  domain_block: string[]; domain_allow: string[]; upload_exts: string[]; external_ip_allow: string[];
  force_totp: boolean;
  forms_public: "off" | "no_files" | "on"; forms_max_responses: number;
  api_token_max_days: number;
  alert_files_per_hour: number; alert_failed_logins: number; alert_new_network: boolean;
  monthly_report: boolean;
  workspaces: "off" | "admins" | "staff";
  workspace_max_days: number;
}

export interface TraceHit {
  source: string; via: string; code: string; file_id: string; file_name: string; share_id: string | null;
  owner_email: string; recipient_email: string; ip: string; at: string; method: string;
}
export type IncidentKind = "person" | "file" | "ip";
export interface IncidentQuery { kind: IncidentKind; value: string }
export interface IncidentReport {
  accounts: { id: string; email: string; role: UserRole; disabled: boolean; sessions: number; tokens: number }[];
  files: { id: string; name: string; owner_email: string; deleted: boolean }[];
  shares: { id: string; owner_email: string; active: boolean; created_at: string; files: string[]; recipients: { email: string; revoked: boolean; viewed_at: string | null; downloaded_at: string | null }[] }[];
  workspaces: { id: string; name: string; owner_email: string; active: boolean; members: string[]; got: string[] }[];
  events: { at: string; actor: string; ip: string; action: string; result: string; file: string }[];
  truncated: boolean;
}
export interface TraceResult { hits: TraceHit[]; analyzed: boolean; sha256?: string }

export type UserRole = "staff" | "admin" | "vendor";
export interface Holdings { files: number; bytes: number; shares: number; requests: number; forms: number; vendors: number; workspaces: number }
export interface UserInfo {
  id: string; email: string; display_name: string; role: UserRole; auth_source: string; status: string;
  totp_enabled: boolean; last_login_at: string | null; created_at: string;
}
export type UserAction = "disable" | "enable" | "reset-totp" | "reinvite";

export interface AuditRow {
  id: number; at: string; actor_type: string; actor_id: string; actor_label: string; ip: string; user_agent: string;
  action: string; target_type: string; target_id: string; result: string; detail: Record<string, unknown>;
}
export type AuditQuery = { since?: string; until?: string; actor?: string; action?: string; target?: string; before?: number };
export interface ForwardingStatus { enabled: boolean; pending: number; last_ok_at: string | null; failing_since: string | null; last_error: string; alert: boolean }
export interface AlertInfo { id: string; kind: "many_files" | "logins_account" | "logins_ip" | "new_network" | "audit_lost"; subject: string; label: string; ip: string; count: number; created_at: string; last_at: string; acked_at: string | null; acked_by: string }
export interface TokenInfo { id: string; name: string; scopes: string[]; created_at: string; expires_at: string; expired: boolean; last_used_at: string | null; last_ip: string }
export interface TokenList { max_days: number; scopes: string[]; tokens: TokenInfo[] }
export interface NotifyPrefs { first_open: boolean; download: boolean; upload: boolean }

export type FieldType = "short_text" | "long_text" | "single_choice" | "multi_choice" | "number" | "date" | "email" | "file";
export interface FormField {
  id?: string; type: FieldType; label: string; help: string; required: boolean;
  options?: string[]; max_len?: number; min?: string | null; max?: string | null; max_files?: number; max_bytes?: number; exts?: string[];
}
export type FormMode = "listed" | "public";
export type FormNotify = "each" | "daily" | "off";
export interface FormSummary {
  id: string; title: string; mode: FormMode; created_at: string; expires_at: string; closed: boolean; expired: boolean;
  response_count: number; max_responses: number; respondent_count: number; owner_email?: string;
}
export interface FormDetailInfo extends FormSummary {
  url: string; description: string; fields: (FormField & { id: string })[]; notify: FormNotify; updated_at: string;
  respondents: { id: string; email: string; first_opened_at: string | null; submitted_at: string | null }[];
}
export interface FormReq {
  title: string; description: string; mode: FormMode; emails: string[]; fields: FormField[];
  expires_at: string; max_responses: number; notify: FormNotify;
}
export interface FormAttachment { id: string; field: string; name: string; size: number; scan_status: ScanStatus; saved: boolean; deleted: boolean }
export interface FormResponseRow { id: string; submitted_at: string; respondent: string; ip: string; attachments: FormAttachment[] }
export type FormAnswer = { t?: string; c?: string[]; f?: string[] };
export interface FormResponseDetail extends FormResponseRow { answers: Record<string, FormAnswer> }
export interface FormFieldSummary { id: string; answered: number; counts?: Record<string, number>; min?: string; max?: string; mean?: string }
export interface PublicField {
  id: string; type: FieldType; label: string; help: string; required: boolean; options?: string[]; max_len?: number;
  min?: string | null; max?: string | null; max_files?: number; max_bytes?: number; exts?: string[]; disabled?: boolean;
}
export interface FormLanding { title: string; description: string; mode: FormMode; owner_name: string; expires_at: string; fields: PublicField[] }
export interface FormSession { submitted: boolean; listed: boolean; files: FormAttachment[] }

export class ApiError extends Error {
  status: number;
  field?: string;
  code?: string;
  fileIds?: string[];
  constructor(status: number, error: string, field?: string, code?: string, fileIds?: string[]) {
    super(error);
    this.status = status;
    this.field = field;
    this.code = code;
    this.fileIds = fileIds;
  }
}

async function call<T>(method: string, url: string, body?: unknown): Promise<T> {
  const form = body instanceof FormData;
  const res = await fetch(url, {
    method,
    credentials: "same-origin",
    headers: body === undefined || form ? undefined : { "Content-Type": "application/json" },
    body: body === undefined || form ? (body as FormData | undefined) : JSON.stringify(body),
  });
  if (!res.ok) {
    const j = await res.json().catch(() => ({}));
    throw new ApiError(res.status, j.error ?? "error", j.field, j.code, j.file_ids);
  }
  return res.status === 204 ? (undefined as T) : res.json();
}

export const api = {
  me: () => call<Me>("GET", "/api/me"),
  authMethods: () => call<{ ldap: boolean; oidc?: boolean; oidc_label?: string }>("GET", "/api/auth/methods"),
  ldapLogin: (username: string, password: string) => call<{ mfa_required: boolean; totp_setup_required?: boolean }>("POST", "/api/auth/ldap", { username, password }),
  login: (email: string, password: string) => call<{ mfa_required: boolean; totp_setup_required?: boolean }>("POST", "/api/auth/login", { email, password }),
  totp: (code: string) => call<void>("POST", "/api/auth/totp", { code }),
  logout: () => call<void>("POST", "/api/auth/logout"),
  changePassword: (current: string, password: string) => call<void>("POST", "/api/me/password", { current, password }),
  totpSetup: () => call<{ otpauth_url: string }>("POST", "/api/me/totp/setup"),
  totpEnable: (code: string) => call<void>("POST", "/api/me/totp/enable", { code }),
  files: () => call<FileInfo[]>("GET", "/api/files"),
  // base is /api for a person's own files, /api/workspaces/{id} in a shared space
  fileVersions: (id: string, base = "/api") => call<FileVersion[]>("GET", `${base}/files/${id}/versions`),
  replaceFile: (id: string, next: string, base = "/api") => call<{ version: number; shares: number }>("POST", `${base}/files/${id}/replace`, { with: next }),
  deleteFile: (id: string, base = "/api") => call<void>("DELETE", `${base}/files/${id}`),
  spaces: () => call<SpaceList>("GET", "/api/workspaces"),
  createSpace: (r: SpaceReq) => call<{ id: string }>("POST", "/api/workspaces", r),
  space: (id: string) => call<SpaceDetail>("GET", `/api/workspaces/${encodeURIComponent(id)}`),
  updateSpace: (id: string, r: SpaceReq) => call<void>("PUT", `/api/workspaces/${id}`, { name: r.name, description: r.description, allow_download: r.allow_download, watermark: r.watermark, expires_at: r.expires_at }),
  endSpace: (id: string) => call<void>("POST", `/api/workspaces/${id}/end`),
  deleteSpace: (id: string) => call<void>("DELETE", `/api/workspaces/${id}`),
  setSpaceNotify: (id: string, on: boolean) => call<void>("PUT", `/api/workspaces/${id}/notify`, { on }),
  adminSpaces: () => call<SpaceOverview[]>("GET", "/api/admin/workspaces"),
  adminEndSpace: (id: string) => call<void>("POST", `/api/admin/workspaces/${id}/end`),
  spaceFiles: (id: string) => call<SpaceFile[]>("GET", `/api/workspaces/${encodeURIComponent(id)}/files`),
  setSpaceMember: (id: string, email: string, role: SpaceRole) => call<void>("POST", `/api/workspaces/${id}/members`, { email, role }),
  removeSpaceMember: (id: string, user: string) => call<void>("DELETE", `/api/workspaces/${id}/members/${user}`),
  setSpaceTags: (id: string, file: string, tags: string[]) => call<{ tags: string[] }>("PUT", `/api/workspaces/${id}/files/${file}/tags`, { tags }),
  createShare: (r: ShareReq) => call<{ id: string }>("POST", "/api/shares", r),
  shares: () => call<ShareSummary[]>("GET", "/api/shares"),
  share: (id: string) => call<ShareDetailInfo>("GET", `/api/shares/${id}`),
  updateShare: (id: string, r: Pick<ShareReq, "file_ids" | "expires_at" | "max_views">) => call<ShareDetailInfo>("PUT", `/api/shares/${id}`, r),
  revokeShare: (id: string) => call<void>("POST", `/api/shares/${id}/revoke`),
  addRecipients: (id: string, emails: string[], vendor_ids: string[] = []) => call<Recipient[]>("POST", `/api/shares/${id}/recipients`, { emails, vendor_ids }),
  revokeRecipient: (id: string, rid: string) => call<void>("POST", `/api/shares/${id}/recipients/${rid}/revoke`),
  recipientLanding: (tk: string) => call<RecipientLanding>("GET", `/api/s/${encodeURIComponent(tk)}`),
  recipientCode: (tk: string, email: string) => call<{ sent: boolean }>("POST", `/api/s/${encodeURIComponent(tk)}/code`, { email }),
  recipientVerify: (tk: string, email: string, code: string) => call<void>("POST", `/api/s/${encodeURIComponent(tk)}/verify`, { email, code }),
  recipientAck: (tk: string) => call<RecipientFiles>("POST", `/api/s/${encodeURIComponent(tk)}/ack`),
  recipientFiles: (tk: string) => call<RecipientFiles>("GET", `/api/s/${encodeURIComponent(tk)}/files`),
  requests: () => call<UploadRequest[]>("GET", "/api/requests"),
  request: (id: string) => call<UploadRequestDetail>("GET", `/api/requests/${id}`),
  createRequest: (r: RequestReq) => call<UploadRequestDetail>("POST", "/api/requests", r),
  revokeRequest: (id: string) => call<void>("POST", `/api/requests/${id}/revoke`),
  intakeLanding: (tk: string) => call<IntakeLanding>("GET", `/api/r/${encodeURIComponent(tk)}`),
  intakeCode: (tk: string, email: string) => call<{ sent: boolean }>("POST", `/api/r/${encodeURIComponent(tk)}/code`, { email }),
  intakeVerify: (tk: string, email: string, code: string) => call<IntakeFiles>("POST", `/api/r/${encodeURIComponent(tk)}/verify`, { email, code }),
  intakeFiles: (tk: string) => call<IntakeFiles>("GET", `/api/r/${encodeURIComponent(tk)}/files`),
  intakeLogout: (tk: string) => call<void>("POST", `/api/r/${encodeURIComponent(tk)}/logout`),
  sendReport: () => call<void>("POST", "/api/admin/report"),
  incident: (q: IncidentQuery) => call<IncidentReport>("POST", "/api/admin/incident", { [q.kind]: q.value }),
  incidentContain: (what: { shares?: string[]; accounts?: string[]; workspaces?: string[]; email?: string }) => call<void>("POST", "/api/admin/incident/contain", what),
  trace: (q: { code: string } | { sha256: string } | File) => {
    if (q instanceof File) {
      const fd = new FormData();
      fd.append("file", q);
      return call<TraceResult>("POST", "/api/admin/trace", fd);
    }
    return call<TraceResult>("POST", "/api/admin/trace", q);
  },
  rules: () => call<Rules>("GET", "/api/rules"),
  saveRules: (r: Rules) => call<{ rules: Rules; affected_shares: number }>("PUT", "/api/admin/rules", r),
  vendors: (activeOnly = false) => call<VendorInfo[]>("GET", activeOnly ? "/api/vendors?active=1" : "/api/vendors"),
  createVendor: (r: VendorReq) => call<VendorInfo>("POST", "/api/vendors", r),
  approveVendor: (id: string) => call<void>("POST", `/api/vendors/${id}/approve`),
  rejectVendor: (id: string) => call<void>("POST", `/api/vendors/${id}/reject`),
  disableVendor: (id: string) => call<void>("POST", `/api/vendors/${id}/disable`),
  enableVendor: (id: string) => call<void>("POST", `/api/vendors/${id}/enable`),
  reinviteVendor: (id: string) => call<void>("POST", `/api/vendors/${id}/reinvite`),
  setVendorExpiry: (id: string, expires_at: string) => call<void>("PATCH", `/api/vendors/${id}`, { expires_at }),
  vendorShares: () => call<VendorShareSummary[]>("GET", "/api/vendor/shares"),
  vendorShareAck: (id: string) => call<RecipientFiles>("POST", `/api/vendor/shares/${encodeURIComponent(id)}/ack`),
  vendorShareFiles: (id: string) => call<RecipientFiles>("GET", `/api/vendor/shares/${encodeURIComponent(id)}`),
  vendorRecipients: () => call<VendorTarget[]>("GET", "/api/vendor/recipients"),
  vendorUploads: () => call<VendorUploadInfo[]>("GET", "/api/vendor/uploads"),
  inviteInfo: (tk: string) => call<{ email: string; otpauth_url: string }>("GET", `/api/invite/${encodeURIComponent(tk)}`),
  inviteActivate: (tk: string, password: string, code: string) => call<void>("POST", `/api/invite/${encodeURIComponent(tk)}`, { password, code }),
  recipientLogout: (tk: string) => call<void>("POST", `/api/s/${encodeURIComponent(tk)}/logout`),
  adminShares: (q: string, offset: number) => call<(ShareSummary & { owner_email: string })[]>("GET", `/api/admin/shares?q=${encodeURIComponent(q)}&offset=${offset}`),
  adminShare: (id: string) => call<ShareDetailInfo>("GET", `/api/admin/shares/${id}`),
  adminRevokeShare: (id: string) => call<void>("POST", `/api/admin/shares/${id}/revoke`),
  adminRequests: (q: string, offset: number) => call<(UploadRequest & { owner_email: string })[]>("GET", `/api/admin/requests?q=${encodeURIComponent(q)}&offset=${offset}`),
  adminRequest: (id: string) => call<UploadRequestDetail>("GET", `/api/admin/requests/${id}`),
  adminRevokeRequest: (id: string) => call<void>("POST", `/api/admin/requests/${id}/revoke`),
  adminUsers: () => call<UserInfo[]>("GET", "/api/admin/users"),
  adminCreateUser: (email: string, display_name: string, role: string) => call<UserInfo>("POST", "/api/admin/users", { email, display_name, role }),
  adminHoldings: (id: string) => call<Holdings>("GET", `/api/admin/users/${id}/holdings`),
  adminHandover: (id: string, to: string) => call<void>("POST", `/api/admin/users/${id}/handover`, { to }),
  adminUserAction: (id: string, a: UserAction) => call<void>("POST", `/api/admin/users/${id}/${a}`),
  adminSetRole: (id: string, role: string) => call<void>("PATCH", `/api/admin/users/${id}`, { role }),
  activateInfo: (tk: string) => call<{ email: string; totp_required: boolean; otpauth_url: string }>("GET", `/api/activate/${encodeURIComponent(tk)}`),
  activate: (tk: string, password: string, code: string) => call<void>("POST", `/api/activate/${encodeURIComponent(tk)}`, { password, code }),
  totpSetupPending: () => call<{ otpauth_url: string }>("POST", "/api/auth/totp/setup"),
  totpEnroll: (code: string) => call<{ mfa_required: boolean }>("POST", "/api/auth/totp/enroll", { code }),
  auditList: (q: AuditQuery) => call<{ entries: AuditRow[]; next_before: number }>("GET", `/api/admin/audit${auditQS(q)}`),
  auditExportURL: (q: AuditQuery) => `/api/admin/audit/export${auditQS({ ...q, before: undefined })}`,
  auditVerify: () => call<{ checked: number; bad_id: number; lost_id: number }>("POST", "/api/admin/audit/verify"),
  auditForwarding: () => call<ForwardingStatus>("GET", "/api/admin/audit/forwarding"),
  shareAudit: (id: string, admin: boolean) => call<{ entries: AuditRow[] }>("GET", `/api/${admin ? "admin/" : ""}shares/${encodeURIComponent(id)}/audit`),
  alerts: (all = false) => call<{ open: number; alerts: AlertInfo[] }>("GET", `/api/admin/alerts${all ? "?all=1" : ""}`),
  ackAlert: (id: string) => call<void>("POST", `/api/admin/alerts/${id}/ack`),
  tokens: () => call<TokenList>("GET", "/api/me/tokens"),
  createToken: (r: { name: string; scopes: string[]; days: number }) => call<TokenInfo & { token: string }>("POST", "/api/me/tokens", r),
  deleteToken: (id: string) => call<void>("DELETE", `/api/me/tokens/${id}`),
  getNotifyPrefs: () => call<NotifyPrefs>("GET", "/api/me/notifications"),
  putNotifyPrefs: (p: NotifyPrefs) => call<void>("PUT", "/api/me/notifications", p),
  forms: () => call<FormSummary[]>("GET", "/api/forms"),
  form: (id: string, admin = false) => call<FormDetailInfo>("GET", `/api/${admin ? "admin/" : ""}forms/${id}`),
  createForm: (r: FormReq) => call<FormDetailInfo>("POST", "/api/forms", r),
  updateForm: (id: string, r: FormReq) => call<FormDetailInfo>("PUT", `/api/forms/${id}`, r),
  deleteForm: (id: string) => call<void>("DELETE", `/api/forms/${id}`),
  closeForm: (id: string, admin = false) => call<void>("POST", `/api/${admin ? "admin/" : ""}forms/${id}/close`),
  copyForm: (id: string, suffix: string) => call<FormDetailInfo>("POST", `/api/forms/${id}/copy`, { suffix }),
  formResponses: (id: string, admin = false) => call<FormResponseRow[]>("GET", `/api/${admin ? "admin/" : ""}forms/${id}/responses`),
  formResponse: (id: string, rid: string, admin = false) => call<FormResponseDetail>("GET", `/api/${admin ? "admin/" : ""}forms/${id}/responses/${rid}`),
  deleteFormResponse: (id: string, rid: string) => call<void>("DELETE", `/api/forms/${id}/responses/${rid}`),
  saveFormFile: (id: string, rid: string, fid: string) => call<void>("POST", `/api/forms/${id}/responses/${rid}/files/${fid}/save`),
  formSummary: (id: string, admin = false) => call<{ responses: number; fields: FormFieldSummary[] }>("GET", `/api/${admin ? "admin/" : ""}forms/${id}/summary`),
  formExportURL: (id: string, admin = false) => `/api/${admin ? "admin/" : ""}forms/${id}/export`,
  adminForms: (q: string, offset: number) => call<FormSummary[]>("GET", `/api/admin/forms?q=${encodeURIComponent(q)}&offset=${offset}`),
  fillLanding: (tk: string) => call<FormLanding>("GET", `/api/f/${encodeURIComponent(tk)}`),
  fillCode: (tk: string, email: string) => call<{ sent: boolean }>("POST", `/api/f/${encodeURIComponent(tk)}/code`, { email }),
  fillVerify: (tk: string, email: string, code: string) => call<FormSession>("POST", `/api/f/${encodeURIComponent(tk)}/verify`, { email, code }),
  fillOpen: (tk: string) => call<FormSession>("POST", `/api/f/${encodeURIComponent(tk)}/open`),
  fillSession: (tk: string) => call<FormSession>("GET", `/api/f/${encodeURIComponent(tk)}/session`),
  fillRemoveFile: (tk: string, fid: string) => call<void>("DELETE", `/api/f/${encodeURIComponent(tk)}/files/${fid}`),
  fillSubmit: (tk: string, answers: Record<string, string | string[]>, website: string) => call<{ ok: boolean }>("POST", `/api/f/${encodeURIComponent(tk)}/submit`, { answers, website }),
  fillLogout: (tk: string) => call<void>("POST", `/api/f/${encodeURIComponent(tk)}/logout`),
};


function auditQS(q: AuditQuery): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(q)) if (v) p.set(k, String(v));
  const s = p.toString();
  return s ? `?${s}` : "";
}

export const fmtSize = (n: number, lng: string) => {
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) {
    n /= 1024;
    i++;
  }
  return `${new Intl.NumberFormat(lng, { maximumFractionDigits: i ? 1 : 0 }).format(n)} ${u[i]}`;
};

export const fmtDate = (s: string, lng: string) =>
  new Intl.DateTimeFormat(lng, { dateStyle: "medium", timeStyle: "short" }).format(new Date(s));

// full-page navigation, behind an object so tests can stub it (jsdom's location.assign is not spyable)
export const nav = { go: (href: string) => window.location.assign(href) };

// Preflight for a download link: HEAD runs every server-side refusal but sends no body, so the
// code comes from the status; a 403 has several reasons, so one GET (JSON on refusal, never a download) names it.
export async function headFile(url: string): Promise<void> {
  const res = await fetch(url, { method: "HEAD", credentials: "same-origin" });
  if (res.ok) return;
  let code = res.status === 403 ? "forbidden" : res.status === 409 ? "scan_pending" : res.status === 429 ? "rate_limited" : "error";
  if (res.status === 403) {
    const ac = new AbortController();
    const r = await fetch(url, { credentials: "same-origin", signal: ac.signal }).catch(() => null);
    if (r?.ok) ac.abort(); // the file itself: never read its body
    else {
      const body = await r?.json().catch(() => null);
      if (typeof body?.error === "string") code = body.error;
    }
  }
  throw new ApiError(res.status, code);
}
