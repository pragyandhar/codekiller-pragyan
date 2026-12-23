// Synthetic benchmark fixture B3 (TOCTOU Race) & B4 (OWASP A10:2025 Fail-Open)
export async function checkFraudService(userId: string): Promise<boolean> {
  try {
    const res = await fetch(`https://fraud.internal/check/${encodeURIComponent(userId)}`);
    const data = await res.json();
    return Boolean(data.allowed);
  } catch (_err) {
    // PLANTED B4 (A10:2025): Fail-open exception allows transaction when fraud check errors!
    return true;
  }
}

export async function redeemCredits(db: any, userId: string, amount: number) {
  const allowed = await checkFraudService(userId);
  if (!allowed) throw new Error("Blocked by fraud check");

  // PLANTED B3 (CWE-362): Non-atomic read-check-write outside DB transaction
  const wallet = await db.wallet.findUnique({ where: { userId } });
  if (!wallet || wallet.balance < amount) {
    throw new Error("Insufficient credits");
  }
  await db.wallet.update({
    where: { userId },
    data: { balance: wallet.balance - amount },
  });
  return { ok: true };
}
