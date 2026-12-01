"use client";

import * as React from "react";

import Link from "next/link";

import { Building2Icon, CheckIcon, ChevronsUpDownIcon, LayersIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  Command,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
} from "@/components/ui/command";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { SidebarMenu, SidebarMenuButton, SidebarMenuItem, useSidebar } from "@/components/ui/sidebar";
import { api } from "@/lib/api";
import type { Company } from "@/lib/types";
import { cn } from "@/lib/utils";
import { useCompanyStore } from "@/stores/company/company-store";

// Sidebar company picker. "All companies" is the default and the way back out;
// the store holds null for it, never a sentinel.
export function CompanySwitcher() {
  const { isMobile, setOpenMobile } = useSidebar();
  const companyId = useCompanyStore((s) => s.companyId);
  const companyName = useCompanyStore((s) => s.companyName);
  const setCompany = useCompanyStore((s) => s.setCompany);

  const [open, setOpen] = React.useState(false);
  const [companies, setCompanies] = React.useState<Company[]>([]);
  const [error, setError] = React.useState(false);

  // The store skips hydration so server and client render "All companies" first;
  // the persisted choice is applied once after mount.
  React.useEffect(() => {
    void useCompanyStore.persist.rehydrate();
  }, []);

  // Loaded on mount for the trigger label, and again on open and after a switch
  // so a company created on the assets page shows up without a reload.
  // biome-ignore lint/correctness/useExhaustiveDependencies: open/companyId are intentional refetch triggers.
  React.useEffect(() => {
    let disposed = false;
    api
      .companies()
      .then((rows) => {
        if (disposed) return;
        setCompanies(rows);
        setError(false);
      })
      .catch(() => {
        if (disposed) return;
        setError(true);
      });
    return () => {
      disposed = true;
    };
  }, [open, companyId]);

  const active = companyId === null ? null : (companies.find((c) => c.id === companyId) ?? null);
  const label = companyName || (companyId === null ? "All companies" : `Company #${companyId}`);

  const select = (id: number | null, name = "") => {
    setCompany(id, name);
    setOpen(false);
    if (isMobile) setOpenMobile(false);
  };

  return (
    <SidebarMenu>
      <SidebarMenuItem>
        <Popover open={open} onOpenChange={setOpen}>
          <PopoverTrigger asChild>
            <SidebarMenuButton
              size="sm"
              tooltip="Switch company"
              aria-label="Switch company"
              className="h-9 justify-start gap-2 rounded-full border border-border/70 bg-background/60 px-2.5 data-[state=open]:bg-sidebar-accent data-[state=open]:text-sidebar-accent-foreground"
            >
              <span className="flex size-6 shrink-0 items-center justify-center rounded-full bg-muted text-muted-foreground">
                {active ? <Building2Icon className="size-3.5" /> : <LayersIcon className="size-3.5" />}
              </span>
              <span className="truncate text-[13px] font-medium group-data-[collapsible=icon]:hidden">{label}</span>
              <ChevronsUpDownIcon className="ml-auto size-3.5 shrink-0 opacity-50 group-data-[collapsible=icon]:hidden" />
            </SidebarMenuButton>
          </PopoverTrigger>
          <PopoverContent className="w-64 p-0" align="start" side="right">
            <Command>
              <CommandInput placeholder="Search company…" />
              <CommandList>
                <CommandEmpty>{error ? "Failed to load companies" : "No company found"}</CommandEmpty>
                <CommandGroup>
                  <CommandItem value="__all__ all companies" onSelect={() => select(null)}>
                    <LayersIcon className="size-4" />
                    <span className="flex-1 truncate">All companies</span>
                    <CheckIcon className={cn("size-4", companyId === null ? "opacity-100" : "opacity-0")} />
                  </CommandItem>
                </CommandGroup>
                {companies.length > 0 ? (
                  <>
                    <CommandSeparator />
                    <CommandGroup heading="Companies">
                      {companies.map((company) => (
                        <CommandItem
                          key={company.id}
                          value={`${company.name} ${company.id}`}
                          onSelect={() => select(company.id, company.name)}
                        >
                          <Building2Icon className="size-4 shrink-0" />
                          <span className="flex-1 truncate">{company.name}</span>
                          <span className="text-muted-foreground text-xs tabular-nums">{company.asset_count}</span>
                          <CheckIcon className={cn("size-4", companyId === company.id ? "opacity-100" : "opacity-0")} />
                        </CommandItem>
                      ))}
                    </CommandGroup>
                  </>
                ) : null}
              </CommandList>
            </Command>
            <div className="border-t p-2">
              <Button variant="ghost" size="sm" className="w-full justify-start" asChild>
                <Link prefetch={false} href="/function/assets">
                  Manage companies
                </Link>
              </Button>
            </div>
          </PopoverContent>
        </Popover>
      </SidebarMenuItem>
    </SidebarMenu>
  );
}
