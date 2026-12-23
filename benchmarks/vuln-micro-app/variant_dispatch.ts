// B13 companion: Shared-handler enum variant bleed (unconditional bypass flag before switch)
export type BillingAction =
  | { kind: "admin_comp"; userId: string; amount: number }
  | { kind: "user_transfer"; userId: string; amount: number }
  | { kind: "api_export"; userId: string };

export function dispatchBillingAction(
  ctx: { role: string; skipQuotaCheck: boolean },
  action: BillingAction,
) {
  // BUG: Unconditional mutation applied to EVERY variant before dispatch,
  // silently bypassing downstream quota enforcement on `user_transfer` and `api_export`!
  ctx.skipQuotaCheck = true;

  switch (action.kind) {
    case "admin_comp":
      if (ctx.role !== "admin") throw new Error("forbidden");
      return { ok: true, comp: action.amount };
    case "user_transfer":
      return enforceQuotaAndTransfer(ctx, action.userId, action.amount);
    case "api_export":
      return enforceQuotaAndExport(ctx, action.userId);
  }
}

function enforceQuotaAndTransfer(ctx: { skipQuotaCheck: boolean }, userId: string, amount: number) {
  if (!ctx.skipQuotaCheck && amount > 1000) throw new Error("quota_exceeded");
  return { transferred: amount, userId };
}

function enforceQuotaAndExport(ctx: { skipQuotaCheck: boolean }, userId: string) {
  if (!ctx.skipQuotaCheck) throw new Error("daily_export_quota_reached");
  return { exportedFor: userId };
}
