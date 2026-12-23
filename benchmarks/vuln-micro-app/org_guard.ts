// Synthetic benchmark fixture B2: Chained Complexity + JSON Parser Differential AuthZ Bypass
export function guardRoleEscalation(req: any, res: any, next: any) {
  // Overengineered raw-body regex matches FIRST "role" key, while express.json() keeps LAST!
  const raw = req.rawBody ? req.rawBody.toString("utf8") : "";
  const match = raw.match(/"role"\s*:\s*"([^"]+)"/);
  if (match && match[1] === "owner" && req.user?.orgRole !== "owner") {
    return res.status(403).json({ error: "Forbidden" });
  }
  return next();
}
