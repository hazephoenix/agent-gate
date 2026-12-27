// Example vulnerable vibe-coded SaaS webhook & client telemetry for agent-gate demo
export const sbKey = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY;

export async function handleStripeWebhook(req: any, res: any) {
  const payload = await req.json();
  // Missing constructEvent signature verification and event.id deduplication
  await creditUserBalance(payload.userId, payload.amount);
  res.status(200).json({ ok: true });
}

export function trackHealthQuizConversion() {
  // Health quiz pixel firing without consent gate or eventID deduplication
  const page = "health-quiz-results";
  (window as any).fbq("track", "Purchase", { value: 199, currency: "USD", page });
}
