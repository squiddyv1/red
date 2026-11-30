import type { ReactNode } from "react";

import { cn } from "@/lib/utils";

export function PageHeader({
  title,
  description,
  actions,
  children,
  className,
  headingLevel = 1,
  size = "default",
}: {
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  children?: ReactNode;
  className?: string;
  // Embedded panels render inside a page that already has its h1, so they use an
  // h2 and a compact scale instead of repeating the page title.
  headingLevel?: 1 | 2;
  size?: "default" | "compact";
}) {
  const headingClassName = cn(
    "font-semibold text-foreground",
    size === "compact"
      ? "text-lg leading-7 tracking-[-0.02em]"
      : "text-2xl tracking-[-0.03em] sm:text-[28px] sm:leading-9",
  );

  return (
    <div data-slot="page-header" data-size={size} className={cn("flex flex-col gap-4", className)}>
      <div className="flex min-w-0 flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 space-y-1.5">
          {headingLevel === 2 ? (
            <h2 className={headingClassName}>{title}</h2>
          ) : (
            <h1 className={headingClassName}>{title}</h1>
          )}
          {description ? <p className="max-w-3xl text-sm leading-6 text-muted-foreground">{description}</p> : null}
        </div>
        {actions ? <div className="flex shrink-0 flex-wrap items-center gap-2 sm:justify-end">{actions}</div> : null}
      </div>
      {children}
    </div>
  );
}
