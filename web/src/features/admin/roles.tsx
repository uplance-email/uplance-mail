// Team roles in the admin pages (internal/store/staff.go): their names and
// what each may do, the chip on a person, and which roles someone may give
// whom (internal/admin/roles.go decides; this only hides what it would refuse).

import { can, staffRank, type StaffRole, type User } from "@/api";
import { Chip } from "@/components/ui";
import { useT } from "./i18n";

/** A role as PUT /api/admin/users/{id}/role takes it ("none" for customers). */
export type RoleName = "none" | Exclude<StaffRole, "">;

export const ROLE_LABEL = {
  owner: "role.owner", admin: "role.admin", moderator: "role.moderator", support: "role.support", none: "role.none",
} as const satisfies Record<RoleName, string>;

export const ROLE_TEXT = {
  owner: "role.owner.text", admin: "role.admin.text", moderator: "role.moderator.text", support: "role.support.text", none: "role.none.text",
} as const satisfies Record<RoleName, string>;

export const roleName = (role: StaffRole | undefined): RoleName => role || "none";

/** A team role as a small tag; nothing for customers. */
export function RoleChip({ role }: { role: StaffRole | undefined }) {
  const t = useT();
  if (!role) return null;
  return <Chip tone={role === "owner" ? "owner" : role === "admin" ? "admin" : "default"}>{t(ROLE_LABEL[role])}</Chip>;
}

/**
 * The roles viewer may set on target (the current one included), [] when
 * they may not change it at all: never their own; the owner's only by
 * handing ownership over; admin is the owner's to give and take; support
 * and moderator need a rank above the target. A suspended account gets no
 * role, so then only "none" is left besides the current one.
 */
export function roleChoices(viewer: User, target: { id: number; staffRole: StaffRole; status: string }): RoleName[] {
  if (viewer.id === target.id || !can(viewer, "admin") || target.staffRole === "owner") return [];
  const owner = can(viewer, "owner");
  if (!owner && staffRank(target.staffRole) >= staffRank("admin")) return [];
  const all: RoleName[] = owner ? ["none", "support", "moderator", "admin"] : ["none", "support", "moderator"];
  const current = roleName(target.staffRole);
  return target.status === "active" ? all : all.filter(r => r === "none" || r === current);
}
