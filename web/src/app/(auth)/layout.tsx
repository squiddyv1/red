import type { ReactNode } from "react";

export default function AuthLayout({ children }: { readonly children: ReactNode }) {
  return (
    <main className="flex min-h-dvh flex-col items-center justify-center bg-background px-5 py-10">
      <div className="w-full max-w-[400px]">
        <div className="mb-7 flex flex-col items-center gap-2 text-center">
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img src="/logo.png" alt="Red" width={36} height={36} className="size-9" />
          <div className="flex flex-col gap-0.5">
            <span className="font-heading font-semibold text-[17px] tracking-tight">Red</span>
            <span className="text-[13px] text-muted-foreground">Security testing workspace</span>
          </div>
        </div>
        <div className="rounded-[24px] bg-card p-6 sm:p-8">{children}</div>
      </div>
    </main>
  );
}
