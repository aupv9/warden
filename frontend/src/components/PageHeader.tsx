import { useEffect, useRef, type ReactNode } from "react";
import { useLocation } from "react-router";

/** The 52 px bar at the top of every page: title, optional segmented views, actions on the right.
 *  On phones it wraps into a normal heading block. */
export function PageHeader({
  title,
  titleAs: Title = "h1",
  children,
  actions,
}: {
  title: ReactNode;
  /** "div" when the page's h1 is further down (the issue page puts its title there). */
  titleAs?: "h1" | "div";
  children?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <header className="page-head">
      <Title className="page-title">{title}</Title>
      {children && <div className="page-head-mid">{children}</div>}
      {actions && <div className="page-head-actions">{actions}</div>}
    </header>
  );
}

/** A segmented control around links (`nav`) or tab buttons (`tablist`). The active item gets
 *  the white "lifted" look; links mark it with aria-current, tabs with aria-selected. */
export function Segmented({ label, as = "nav", children }: { label: string; as?: "nav" | "tablist" | "group"; children: ReactNode }) {
  if (as === "nav") return <LinkSegments label={label}>{children}</LinkSegments>;
  return (
    <div className="segmented" role={as} aria-label={label}>
      {children}
    </div>
  );
}

/** On a phone the strip scrolls sideways: bring the current page's tab into view. It moves only
 *  the strip (scrollIntoView would also move the page). */
function LinkSegments({ label, children }: { label: string; children: ReactNode }) {
  const ref = useRef<HTMLElement>(null);
  const { pathname, search } = useLocation();
  useEffect(() => {
    const strip = ref.current;
    const current = strip?.querySelector<HTMLElement>("[aria-current='page'], .active");
    if (!strip || !current || strip.scrollWidth <= strip.clientWidth) return;
    const box = strip.getBoundingClientRect();
    const tab = current.getBoundingClientRect();
    if (tab.left < box.left || tab.right > box.right) strip.scrollLeft += tab.left - box.left - (box.width - tab.width) / 2;
  }, [pathname, search]);
  return (
    <nav className="segmented" aria-label={label} ref={ref}>
      {children}
    </nav>
  );
}

/** A keyboard key hint. */
export function Kbd({ children }: { children: ReactNode }) {
  return <kbd className="kbd">{children}</kbd>;
}
