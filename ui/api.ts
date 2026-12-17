import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

export interface Status {
  exists: boolean;
  unlocked: boolean;
  path: string;
}

export interface ItemSummary {
  id: string;
  title: string;
  username: string;
  url: string;
  hasTotp: boolean;
}

export interface Item {
  id: string;
  title: string;
  username: string;
  password: string;
  url: string;
  totp: string;
  notes: string;
  updatedAt: number;
}

export type ItemInput = Omit<Item, "id" | "updatedAt"> & { id: string | null; shareWithAgents?: boolean | null };

export interface SaveResult {
  id: string;
  sharedAs: string | null;
  agentAccessTurnedOn: boolean;
}

export type Detection =
  | { kind: "service"; label: string; host: string; name: string; sensitive: boolean }
  | { kind: "websiteLogin"; site: string | null }
  | { kind: "unknownKey" }
  | { kind: "empty" };

export interface Sharing {
  name: string;
  host: string;
  paused: boolean;
  website: boolean;
  auto: boolean;
}

export interface FillRequest {
  id: string;
  login: string;
  site: string;
  url: string;
  agent: string;
  createdAt: number;
}

export interface Code {
  code: string;
  remaining: number;
  period: number;
}

export type CopyField = "username" | "password" | "totp";

export type Auth =
  | { kind: "bearer" }
  | { kind: "basic" }
  | { kind: "header"; name: string }
  | { kind: "query"; name: string }
  | { kind: "website" };

export interface AgentInfo {
  id: string;
  name: string;
  installed: boolean;
  connected: boolean;
}

export interface AccessRequest {
  id: string;
  host: string;
  reason: string;
  name: string;
  auth: Auth;
  agent: string;
  createdAt: number;
  knownService: boolean;
  authDiffers: boolean;
}

export interface GrantView {
  id: string;
  name: string;
  host: string;
  auth: Auth;
  itemId: string;
  login: string;
  paused: boolean;
}

export interface Activity {
  at: number;
  name: string;
  method: string;
  host: string;
  path: string;
  status: number;
  note: string;
  agent: string;
}

export interface AgentStatus {
  enabled: boolean;
  running: boolean;
  url: string;
  pending: AccessRequest[];
  fills: FillRequest[];
  grants: GrantView[];
  activity: Activity[];
}

export interface Preset {
  label: string;
  host: string;
  name: string;
  auth: Auth;
  keyHint: string;
}

export interface ImportResult {
  ids: string[];
  /** Already in Keyhold. */
  existing: number;
  /** The same login more than once in the file; imported once. */
  repeated: number;
  skipped: number;
  at: number;
  file: string;
}

export interface ApproveInput {
  requestId: string | null;
  name: string;
  itemId: string;
  host: string;
  auth: Auth;
}

export const api = {
  status: () => invoke<Status>("status"),
  createVault: (password: string) => invoke<void>("create_vault", { password }),
  unlock: (password: string) => invoke<void>("unlock", { password }),
  lock: () => invoke<void>("lock"),
  listItems: () => invoke<ItemSummary[]>("list_items"),
  getItem: (id: string) => invoke<Item>("get_item", { id }),
  saveItem: (input: ItemInput) => invoke<SaveResult>("save_item", { input }),
  detectService: (password: string, url: string) => invoke<Detection>("detect_service", { password, url }),
  generatePassword: (length: number, symbols: boolean) => invoke<string>("generate_password", { length, symbols }),
  itemSharing: (id: string) => invoke<Sharing | null>("item_sharing", { id }),
  deleteItem: (id: string) => invoke<void>("delete_item", { id }),
  restoreItem: (item: Item) => invoke<void>("restore_item", { item }),
  totpCode: (id: string) => invoke<Code>("totp_code", { id }),
  copyField: (id: string, field: CopyField) => invoke<void>("copy_field", { id, field }),
  activity: () => invoke<void>("activity"),
  agentStatus: () => invoke<AgentStatus>("agent_status"),
  agentListAgents: () => invoke<AgentInfo[]>("agent_list_agents"),
  agentSetEnabled: (enabled: boolean) => invoke<void>("agent_set_enabled", { enabled }),
  agentConnect: (id: string) => invoke<void>("agent_connect", { id }),
  agentDisconnect: (id: string) => invoke<void>("agent_disconnect", { id }),
  agentCopySnippet: () => invoke<void>("agent_copy_snippet"),
  agentResetToken: () => invoke<void>("agent_reset_token"),
  agentApprove: (input: ApproveInput) => invoke<void>("agent_approve", { input }),
  agentDeny: (requestId: string) => invoke<void>("agent_deny", { requestId }),
  agentAnswerFill: (id: string, allow: boolean) => invoke<void>("agent_answer_fill", { id, allow }),
  agentRemoveGrant: (id: string) => invoke<void>("agent_remove_grant", { id }),
  agentResumeGrant: (id: string) => invoke<void>("agent_resume_grant", { id }),
  agentPreset: (host: string) => invoke<{ host: string; name: string; auth: Auth }>("agent_preset", { host }),
  agentPresets: () => invoke<Preset[]>("agent_presets"),
  agentMatchingLogins: (host: string) => invoke<string[]>("agent_matching_logins", { host }),
  changeMasterPassword: (current: string, next: string) => invoke<void>("change_master_password", { current, new: next }),
  exportBackup: () => invoke<string | null>("export_backup"),
  checkUpdate: () => invoke<{ current: string; available: string | null; notes: string | null }>("check_update"),
  installUpdate: () => invoke<void>("install_update"),
  exportCsv: (password: string) => invoke<string | null>("export_csv", { password }),
  importCsv: () => invoke<ImportResult | null>("import_csv"),
  undoImport: (ids: string[], at: number) => invoke<number>("undo_import", { ids, at }),
  onAgentChanged: (fn: () => void) => listen("agent-changed", fn),
  onLocked: (fn: () => void) => listen("locked", fn),
};

/** Commands reject with the Rust error string; surface it as-is. */
export function errorText(e: unknown): string {
  return typeof e === "string" ? e : e instanceof Error ? e.message : "Something went wrong.";
}
