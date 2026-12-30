import type { ReactNode } from "react";
import { InfoIcon } from "./Icons";
import { Popover } from "./Popover";

/** A short explanation behind an (i) button. A `title` tooltip can't be reached by keyboard or
 *  touch, so this is a popover: Enter or a tap opens it, Esc or a click elsewhere closes it. */
export function InfoTip({ about, children, align }: { about: string; children: ReactNode; align?: "start" | "end" }) {
  return (
    <Popover
      buttonClassName="info-btn"
      buttonLabel={`About ${about}`}
      panelLabel={`About ${about}`}
      panelClassName="info-pop"
      align={align}
      button={<InfoIcon />}
    >
      {() => <div className="info-body">{children}</div>}
    </Popover>
  );
}
