import { StatusBadge } from "@/components/status-badge";
import type { Finding } from "@/lib/types";

// VerificationBadge shows the automated verification outcome next to the human
// triage status, appending the proof-of-exploitation level when one is declared
// ("Verified L3"). Renders nothing when the finding carries no verification
// status (old in-task nodes and pre-column payloads).
export function VerificationBadge({
  finding,
  dot = false,
}: {
  finding: Pick<Finding, "verification_status" | "poe_level">;
  dot?: boolean;
}) {
  const status = finding.verification_status;
  if (!status) return null;
  const label = status === "verified" && finding.poe_level ? `Verified L${finding.poe_level}` : undefined;
  return <StatusBadge domain="verification" value={status} dot={dot} label={label} />;
}
