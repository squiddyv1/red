import type { ComponentProps, ReactNode } from "react";

import { cn } from "@/lib/utils";

/**
 * Shared page header for the console pages.
 *
 * The eyebrow sits above the title in sentence case (never uppercase / tracked)
 * and can hold a breadcrumb or a section name. Actions wrap under the title on
 * narrow screens instead of being squeezed beside it.
 */
export function PageHeader({
  title,
  subtitle,
  eyebrow,
  actions,
  className,
  titleClassName,
  ...props
}: ComponentProps<"header"> & {
  title: ReactNode;
  subtitle?: ReactNode;
  eyebrow?: ReactNode;
  actions?: ReactNode;
  titleClassName?: string;
}) {
  return (
    <header
      data-slot="page-header"
      className={cn("flex flex-col gap-4 sm:flex-row sm:flex-wrap sm:items-end sm:justify-between", className)}
      {...props}
    >
      <div className="min-w-0 flex-1">
        {eyebrow ? <div className="mb-1 text-xs text-muted-foreground">{eyebrow}</div> : null}
        <h1
          className={cn(
            "font-heading text-[30px] leading-[1.15] font-medium tracking-[-0.01em] text-balance",
            titleClassName,
          )}
        >
          {title}
        </h1>
        {subtitle ? <p className="mt-1 max-w-prose text-sm text-muted-foreground">{subtitle}</p> : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2 sm:justify-end">{actions}</div> : null}
    </header>
  );
}
