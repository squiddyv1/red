"use client";

import { type ReactNode, useEffect, useState } from "react";

import { usePathname } from "next/navigation";

import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { useCurrentUser } from "@/hooks/use-current-user";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";
import { type NavMainItem, sidebarItems } from "@/navigation/sidebar/sidebar-items";

import { AccountSwitcher } from "./sidebar/account-switcher";
import { LayoutControls } from "./sidebar/layout-controls";
import { SearchDialog } from "./sidebar/search-dialog";
import { ThemeSwitcher } from "./sidebar/theme-switcher";

// Task detail pages stay as-is: they bring their own header/Tabs and padding, so no extra global header or padding is stacked here.
function isFullBleed(pathname: string) {
  const p = (() => {
    try {
      return decodeURIComponent(pathname);
    } catch {
      return pathname;
    }
  })();
  // Static export enables trailingSlash, so the list page's own pathname is "/function/tasks/",
  // strip the trailing slash before the prefix test, or the list page would be mistaken for a detail page and lose the global header.
  const normalized = p.replace(/\/+$/, "");
  return normalized.startsWith("/function/tasks/");
}

// Resolves the sidebar entry that matches the current path so the top bar can
// show where you are (group label + page title) instead of a bare trigger.
function navEntries(item: NavMainItem): { title: string; url: string }[] {
  if (item.subItems?.length) {
    return item.subItems.map((sub) => ({ title: sub.title, url: sub.url }));
  }
  if ("url" in item) {
    return [{ title: item.title, url: item.url }];
  }
  return [];
}

function findPageContext(pathname: string): { group: string | null; title: string } | null {
  const decoded = (() => {
    try {
      return decodeURIComponent(pathname);
    } catch {
      return pathname;
    }
  })();
  const path = decoded.replace(/\/+$/, "") || "/";

  let match: { group: string | null; title: string; url: string } | null = null;
  for (const group of sidebarItems) {
    for (const item of group.items) {
      for (const entry of navEntries(item)) {
        const url = entry.url.replace(/\/+$/, "");
        if (path !== url && !path.startsWith(`${url}/`)) continue;
        if (!match || url.length > match.url.length) {
          match = { group: group.label ?? null, title: entry.title, url };
        }
      }
    }
  }

  return match ? { group: match.group, title: match.title } : null;
}

export function MainContent({ children }: { children: ReactNode }) {
  const currentUser = useCurrentUser();
  const pathname = usePathname();
  const [version, setVersion] = useState("");

  useEffect(() => {
    api
      .health()
      .then((h) => setVersion((h.version ?? "").replace(/^v(?=\d)/, "")))
      .catch(() => setVersion(""));
  }, []);

  if (isFullBleed(pathname)) {
    return <>{children}</>;
  }

  const context = findPageContext(pathname);

  return (
    <>
      <header
        className={cn(
          "flex h-12 shrink-0 items-center gap-2 border-border border-b transition-[width,height] ease-linear group-has-data-[collapsible=icon]/sidebar-wrapper:h-12",
          "[html[data-navbar-style=sticky]_&]:sticky [html[data-navbar-style=sticky]_&]:top-0 [html[data-navbar-style=sticky]_&]:z-50 [html[data-navbar-style=sticky]_&]:overflow-hidden [html[data-navbar-style=sticky]_&]:rounded-t-[inherit] [html[data-navbar-style=sticky]_&]:bg-background/85 [html[data-navbar-style=sticky]_&]:backdrop-blur-sm",
        )}
      >
        <div className="flex w-full items-center justify-between gap-3 px-4 lg:px-6">
          <div className="flex min-w-0 items-center gap-1">
            <SidebarTrigger className="-ml-1" />
            <Separator
              orientation="vertical"
              className="mx-2 data-[orientation=vertical]:h-4 data-[orientation=vertical]:self-center"
            />
            {context && (
              <div className="flex min-w-0 items-center gap-2">
                {context.group && <span className="label-caps hidden shrink-0 sm:inline">{context.group}</span>}
                {context.group && (
                  <span className="hidden shrink-0 text-muted-foreground/50 text-xs sm:inline" aria-hidden="true">
                    /
                  </span>
                )}
                <span className="truncate font-medium text-foreground/80 text-xs">{context.title}</span>
              </div>
            )}
          </div>
          <div className="flex shrink-0 items-center gap-1.5">
            <SearchDialog />
            {version && (
              <span className="mr-1 hidden font-medium text-[11px] text-muted-foreground tabular-nums sm:inline">
                Version · {version}
              </span>
            )}
            <LayoutControls />
            <ThemeSwitcher />
            <AccountSwitcher users={[currentUser]} />
          </div>
        </div>
      </header>
      <div className="min-h-0 min-w-0 flex-1 overflow-x-hidden p-4 has-data-[content-padding=false]:p-0 md:p-6 md:has-data-[content-padding=false]:p-0">
        {children}
      </div>
    </>
  );
}
