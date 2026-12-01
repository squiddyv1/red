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

  if (checking) {
    return (
      <div role="status" className="flex items-center justify-center py-12 text-muted-foreground text-sm">
        Checking setup state…
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="space-y-1.5">
        <h1 className="font-heading font-medium text-[30px] leading-[1.15] tracking-[-0.01em]">
          {unavailable ? "Cannot confirm initialization state" : "Set initial password"}
        </h1>
        <p className="text-muted-foreground text-sm">
          {unavailable
            ? "The backend or database is temporarily unavailable. To avoid overwriting a password already set on this instance, setup is temporarily closed — restore the service and try again."
            : "First time using Red? Enter the setup token from the server log, then set a login password for the account (at least 12 characters)"}
        </p>
      </div>
      {unavailable ? (
        <div className="space-y-4">
          {error && (
            <p role="alert" className="rounded-2xl bg-accent px-4 py-3 text-accent-foreground text-sm">
              {error}
            </p>
          )}
          <Button type="button" className="h-10 w-full" onClick={() => window.location.reload()}>
            Retry
          </Button>
        </div>
      ) : (
        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="space-y-2">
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
          <div className="space-y-2">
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
          <div className="space-y-2">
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
          {error && (
            <p role="alert" className="rounded-2xl bg-accent px-4 py-3 text-accent-foreground text-sm">
              {error}
            </p>
          )}
          <Button
            type="submit"
            className="h-10 w-full"
            disabled={loading || !setupToken.trim() || !password || !confirm}
          >
            {loading ? "Saving..." : "Set password and sign in"}
          </Button>
        </form>
      )}
    </div>
  );
}
