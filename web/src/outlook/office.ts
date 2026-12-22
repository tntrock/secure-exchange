// The few parts of Microsoft's office.js the pane uses, as promises.

type Result<T> = { status: string; value: T; error?: { message: string } };
type Callback<T> = (r: Result<T>) => void;
type Recipients = { getAsync: (cb: Callback<{ emailAddress: string }[]>) => void };
type OfficeAttachment = { id: string; name: string; size: number; isInline: boolean; attachmentType: string };
type Item = {
  to: Recipients; cc: Recipients; bcc: Recipients;
  body: {
    getTypeAsync: (cb: Callback<string>) => void;
    setSelectedDataAsync: (data: string, o: { coercionType: string }, cb: Callback<void>) => void;
  };
  getAttachmentsAsync: (cb: Callback<OfficeAttachment[]>) => void;
  getAttachmentContentAsync: (id: string, cb: Callback<{ content: string; format: string }>) => void;
  removeAttachmentAsync: (id: string, cb: Callback<void>) => void;
};
type OfficeJS = {
  AsyncResultStatus: { Failed: string };
  onReady: () => Promise<unknown>;
  context?: { // missing when the page is open in a plain browser
    partitionKey?: string;
    mailbox?: { item?: Item };
    requirements: { isSetSupported: (set: string, version: string) => boolean };
  };
};

export interface Attachment { id: string; name: string; size: number }
export interface Message {
  storageKey: string;
  canReadAttachments: boolean;
  recipients: () => Promise<string[]>;
  attachments: () => Promise<Attachment[]>;
  read: (a: Attachment) => Promise<File>;
  remove: (id: string) => Promise<void>;
  insert: (html: string, text: string) => Promise<void>;
}

const officeJS = () => (window as unknown as { Office?: OfficeJS }).Office;
const ask = <T>(f: (cb: Callback<T>) => void) => new Promise<T>((resolve, reject) =>
  f((r) => (r.status === officeJS()!.AsyncResultStatus.Failed ? reject(new Error(r.error?.message ?? "office")) : resolve(r.value))));

// openMessage resolves to the message being written, or null when the page is not open in Outlook.
export async function openMessage(): Promise<Message | null> {
  const office = officeJS();
  if (!office) return null;
  await office.onReady();
  const context = office.context;
  const item = context?.mailbox?.item;
  if (!context || !item) return null;
  const canReadAttachments = context.requirements.isSetSupported("Mailbox", "1.8"); // not with Exchange on-premises
  return {
    storageKey: `${context.partitionKey ?? ""}sx_outlook_token`,
    canReadAttachments,
    recipients: async () => {
      const all = (await Promise.all([item.to, item.cc, item.bcc].map((r) => ask(r.getAsync.bind(r))))).flat();
      return [...new Set(all.map((r) => r.emailAddress.toLowerCase()).filter(Boolean))];
    },
    // pictures in the text and links to cloud files stay where they are; so do attached messages
    attachments: async () => !canReadAttachments ? [] :
      (await ask<OfficeAttachment[]>((cb) => item.getAttachmentsAsync(cb))).filter((a) => !a.isInline && a.attachmentType === "file")
        .map(({ id, name, size }) => ({ id, name, size })),
    read: async (a) => {
      const c = await ask<{ content: string; format: string }>((cb) => item.getAttachmentContentAsync(a.id, cb));
      if (c.format !== "base64") throw new Error("format");
      return new File([Uint8Array.from(atob(c.content), (ch) => ch.charCodeAt(0))], a.name);
    },
    remove: (id) => ask<void>((cb) => item.removeAttachmentAsync(id, cb)),
    insert: async (html, text) => {
      const type = await ask<string>((cb) => item.body.getTypeAsync(cb));
      await ask<void>((cb) => item.body.setSelectedDataAsync(type === "html" ? html : text, { coercionType: type }, cb));
    },
  };
}
