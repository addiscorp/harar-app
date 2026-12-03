// Shown on a phone that paired but can't unseal (below iOS 26): its share
// can't be handed over until iOS is updated. Pairing such a phone is refused
// (pairRequest); this covers one that paired before that check.
import { canUnseal, enclaveAvailable } from "../native/enclave";
import { unsealWarning } from "../protocol/messages";
import { Card } from "./Card";
import { StatusPill } from "./StatusPill";
import { Type } from "./Type";

export function UnsealWarning({ paired }: { paired: number }) {
  // Without an Enclave (simulator, web) nothing pairs, so there is nothing to warn about.
  const warning = enclaveAvailable() ? unsealWarning({ canUnseal: canUnseal() }, paired) : null;
  if (!warning) return null;
  return (
    <Card>
      <StatusPill label="Can't unseal" tone="warn" />
      <Type>{warning}</Type>
    </Card>
  );
}
