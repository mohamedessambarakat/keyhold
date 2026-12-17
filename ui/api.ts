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

export type ItemInput = Omit<Item, "id" | "updatedAt"> & { id: string | null };

export interface Code {
  code: string;
  remaining: number;
  period: number;
}

export type CopyField = "username" | "password" | "totp";

export const api = {
  status: () => invoke<Status>("status"),
  createVault: (password: string) => invoke<void>("create_vault", { password }),
  unlock: (password: string) => invoke<void>("unlock", { password }),
  lock: () => invoke<void>("lock"),
  listItems: () => invoke<ItemSummary[]>("list_items"),
  getItem: (id: string) => invoke<Item>("get_item", { id }),
  saveItem: (input: ItemInput) => invoke<string>("save_item", { input }),
  deleteItem: (id: string) => invoke<void>("delete_item", { id }),
  restoreItem: (item: Item) => invoke<void>("restore_item", { item }),
  totpCode: (id: string) => invoke<Code>("totp_code", { id }),
  copyField: (id: string, field: CopyField) => invoke<void>("copy_field", { id, field }),
  activity: () => invoke<void>("activity"),
  onLocked: (fn: () => void) => listen("locked", fn),
};

/** Commands reject with the Rust error string; surface it as-is. */
export function errorText(e: unknown): string {
  return typeof e === "string" ? e : e instanceof Error ? e.message : "Something went wrong.";
}
