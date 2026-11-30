"use client";

import { useEffect, useState } from "react";

import { useRouter } from "next/navigation";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";

export default function SetupPage() {
  const router = useRouter();
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [setupToken, setSetupToken] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [checking, setChecking] = useState(true);
  // when the initialization state cannot be fetched, do not default to "not initialized" — that would show the setup form to an
  // instance that already has a password, and following it would overwrite the original. Close the entrance instead.
  const [unavailable, setUnavailable] = useState(false);

  useEffect(() => {
    api
      .authStatus()
      .then(({ initialized }) => {
        if (initialized) router.replace("/login");
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : "Unable to connect to the backend service");
        setUnavailable(true);
      })
      .finally(() => setChecking(false));
  }, [router]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (password !== confirm) {
      setError("The two passwords do not match");
      return;
    }
    if (password.length < 12) {
      setError("Password must be at least 12 characters");
      return;
    }
    setLoading(true);
    setError("");
    try {
      const { token } = await api.initPassword(password, setupToken.trim());
      auth.setToken(token);
      router.replace("/function/tasks");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Initialization failed");
    } finally {
      setLoading(false);
    }
  }

  if (checking) return null;

  return (
    <div className="flex min-h-dvh bg-background lg:p-5">
      {/* Left panel */}
      <div className="hidden flex-col items-center justify-center rounded-l-[28px] border border-r-0 border-border bg-[var(--panel-ink)] lg:flex lg:w-[38%]">
        <div className="flex flex-col items-center gap-6">
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img src="/logo.png" alt="Red" width={40} height={40} className="size-10 brightness-0 invert" />
          <div className="flex flex-col items-center gap-2">
            <span className="font-semibold text-[var(--panel-ink-foreground)] text-xl tracking-[-0.02em]">Red</span>
            <span className="text-[var(--panel-ink-foreground)]/65 text-sm">Security testing workspace</span>
          </div>
        </div>
      </div>

      {/* Right panel */}
      <div className="flex w-full items-center justify-center bg-card px-6 py-10 sm:px-10 lg:w-[62%] lg:rounded-r-[28px] lg:border lg:border-border lg:px-12">
        <div className="w-full max-w-sm space-y-8">
          <div className="flex items-center gap-3 lg:hidden">
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img src="/logo.png" alt="Red" width={36} height={36} className="size-9" />
            <div>
              <p className="font-semibold text-base">Red</p>
              <p className="text-muted-foreground text-xs">Security testing workspace</p>
            </div>
          </div>
          <div className="space-y-2">
            <h1 className="font-semibold text-[28px] tracking-[-0.03em]">
              {unavailable ? "Cannot confirm initialization state" : "Set initial password"}
            </h1>
            <p className="text-muted-foreground text-sm leading-6">
              {unavailable
                ? "The backend or database is temporarily unavailable. To avoid overwriting a password already set on this instance, setup is temporarily closed. Restore the service and try again."
                : "First time using Red? Enter the setup token from the server log, then set a login password for the account (at least 12 characters)."}
            </p>
          </div>
          {unavailable ? (
            <div className="space-y-4">
              {error && <p className="text-[13px] text-destructive">{error}</p>}
              <Button type="button" className="h-11 w-full" onClick={() => window.location.reload()}>
                Retry
              </Button>
            </div>
          ) : (
            <form onSubmit={handleSubmit} className="space-y-4">
              <div className="space-y-1.5">
                <Label htmlFor="setup-token">Setup token</Label>
                <Input
                  id="setup-token"
                  value={setupToken}
                  onChange={(e) => setSetupToken(e.target.value)}
                  placeholder="Printed in the server log at startup"
                  autoFocus
                  autoComplete="off"
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="password">New password</Label>
                <Input
                  id="password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="At least 12 characters"
                  autoComplete="new-password"
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="confirm">Confirm password</Label>
                <Input
                  id="confirm"
                  type="password"
                  value={confirm}
                  onChange={(e) => setConfirm(e.target.value)}
                  placeholder="Enter the password again"
                  autoComplete="new-password"
                />
              </div>
              {error && <p className="text-[13px] text-destructive">{error}</p>}
              <Button
                type="submit"
                className="h-11 w-full"
                disabled={loading || !setupToken.trim() || !password || !confirm}
              >
                {loading ? "Saving..." : "Set password and sign in"}
              </Button>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}
