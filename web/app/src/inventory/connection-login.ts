// SPDX-License-Identifier: Apache-2.0
import type { HostDetails, HostSummary } from "./api";
import type { HostConnectionLogin } from "../ipc/bindings";

export function sshEndpoint(address: string, port: number, username?: string | null, showPort = false) {
  const suffix = showPort || port !== 22 ? `:${port}` : "";
  const host = suffix && address.includes(":") && !address.startsWith("[") ? `[${address}]` : address;
  return `${username ? `${username}@` : ""}${host}${suffix}`;
}

export function loginTitle(login: Pick<HostConnectionLogin, "name" | "username">) {
  return login.name && login.name !== login.username ? `${login.name} (${login.username})` : login.username;
}

export function reviewedLogin(details: HostDetails | null, shownHost: HostSummary, shownLogin: HostConnectionLogin) {
  if (
    details?.id !== shownHost.id ||
    details.name !== shownHost.name ||
    details.address !== shownHost.address ||
    details.port !== shownHost.port
  )
    return null;
  if (!details.logins.some((login) => login.id === shownLogin.id)) return null;
  const login = details.connectionLogins.find((candidate) => candidate.id === shownLogin.id);
  return login &&
    login.revision === shownLogin.revision &&
    login.username === shownLogin.username &&
    login.name === shownLogin.name &&
    login.routeId === shownLogin.routeId &&
    login.route.kind === shownLogin.route.kind &&
    (login.route.kind === "direct" ||
      (shownLogin.route.kind !== "direct" && login.route.name === shownLogin.route.name))
    ? login
    : null;
}
