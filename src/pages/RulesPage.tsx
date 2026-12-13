import {
  Fragment,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from "react";
import { useRulesetDragSort } from "../hooks/useRulesetDragSort";
import { listen } from "@tauri-apps/api/event";
import {
  createRuleSet,
  batchSetRuleTargets,
  deleteRuleSet,
  getRuleSet,
  getSettings,
  listAllNodes,
  listChains,
  listPools,
  listRemoteRuleItems,
  listRuleSets,
  listSubscriptions,
  peekSettings,
  removeRule,
  refreshRemoteRuleSet,
  updateRuleSet,
  reorderRuleSets,
  resetRuleSet,
  resetBuiltinRuleSet,
  saveRule,
  setRuleEnabled,
  setRuleSetDnsStrategy,
  setRuleSetEnabled,
  setRuleSetStrategy,
  refreshGeodata,
  updateSettings,
  type GeodataInfo,
} from "../api";
import { GlassButton } from "../components/GlassButton";
import { nodeTip } from "../nodeTooltip";
import { SolidSelect } from "../components/SolidSelect";
import { GlassSeg } from "../components/GlassSeg";
import { GlassSwitchControl } from "../components/GlassSwitchControl";
import { ErrorModal } from "../components/ErrorModal";
import { useI18n } from "../i18n";
import { extractDomainSuffix } from "./FailuresPage";
import type {
  ChainHop,
  NodePool,
  ProxyChain,
  ProxyNode,
  Rule,
  RuleSetDnsStrategy,
  RuleSetSummary,
  RemoteRulePage,
  RuleTarget,
  RuleType,
  SubscriptionView,
} from "../types";

type RouteFinal = "proxy" | "direct" | "block";

/** Whole-set route picks of the new-set dialog. RuleSetStrategy's "filter"
 *  rides on RuleTarget's "smart" (same concept, different literal — see
 *  strategyLabel); the other literals match their RuleTarget. */
type SetRoutePick = "proxy" | "direct" | "block" | "node" | "filter" | "chain" | "subscription";

/** Decide the rule-row ⋮ menu direction at open time from real geometry:
 *  open downward only while the room below the trigger — bounded by the
 *  table card (overflow: hidden clips the popover, see .rules-table-wrap) —
 *  fits the menu; otherwise open upward, escaping past the card's top edge
 *  (the :has() lift in App.css lets it overlay the toolbar band). Replaces
 *  the old "top 4 rows always flip down": a 1–3 row table has no room below
 *  the last rows either, so the menu was clipped mid-air by the card. Same
 *  walk-the-clipping-ancestors idiom as SolidSelect::shouldFlipUp — pure
 *  getBoundingClientRect math, safe under the root CSS zoom. */
function rowMenuOpensDown(trigger: HTMLElement): boolean {
  // 编辑+删除 two items incl. padding/gap/offset; keep in sync with .rule-menu-pop.
  const estHeight = 78;
  let bottomLimit = window.innerHeight;
  let topLimit = 0;
  let node: HTMLElement | null = trigger.parentElement;
  while (node && node !== document.body) {
    const style = getComputedStyle(node);
    const clips =
      /(auto|scroll|hidden)/.test(style.overflow) ||
      /(auto|scroll|hidden)/.test(style.overflowY);
    if (clips) {
      const rect = node.getBoundingClientRect();
      bottomLimit = Math.min(bottomLimit, rect.bottom);
      topLimit = Math.max(topLimit, rect.top);
    }
    node = node.parentElement;
  }
  const rect = trigger.getBoundingClientRect();
  const roomBelow = bottomLimit - rect.bottom - 6;
  const roomAbove = rect.top - topLimit - 6;
  // Down when it fits; when neither side fits, pick the roomier one.
  return roomBelow >= estHeight || roomBelow >= roomAbove;
}

/**
 * If `payload` is a pasted http(s) URL, suggest what it would actually
 * resolve to for the given rule type — DOMAIN keeps the full hostname,
 * DOMAIN-SUFFIX collapses to the last two labels (via `extractDomainSuffix`,
 * shared with the failures quick-add-rule flow). Returns null when the input
 * isn't a URL, fails to parse, or the rule type has no sensible suggestion
 * (KEYWORD/IP-CIDR/PROCESS — matching a keyword or literal against a full
 * URL isn't meaningful).
 */
function suggestPayloadFromUrl(payload: string, ruleType: RuleType): string | null {
  if (!/^https?:\/\//i.test(payload.trim())) return null;
  if (ruleType !== "domain" && ruleType !== "domain_suffix") return null;
  let hostname: string;
  try {
    hostname = new URL(payload.trim()).hostname;
  } catch {
    return null;
  }
  if (!hostname) return null;
  const suggestion =
    ruleType === "domain" ? hostname : extractDomainSuffix(hostname);
  return suggestion || null;
}

const REMOTE_PAGE_SIZE = 100;

/** Batch entries for the match-content textarea: whitespace (spaces or
 *  newlines) separates entries — one rule per entry on save. */
function parsePayloadEntries(raw: string): string[] {
  return raw
    .split(/\s+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/** Hostname label: alnum (unicode allowed — the backend punycodes it for the
 *  kernel configs), inner hyphens, no leading/trailing hyphen. */
const HOSTNAME_LABEL_RE = /^[\p{L}\p{N}]([\p{L}\p{N}-]*[\p{L}\p{N}])?$/u;

/** Domain / domain-suffix shape: dot-separated labels, no scheme, path,
 *  port or leading dot ("https://a.b" and ".com" both fail here). */
function isValidHostnameShape(v: string): boolean {
  return v.length <= 253 && v.split(".").every((l) => HOSTNAME_LABEL_RE.test(l));
}

/** IPv4: exactly four 0–255 octets, no leading zeros ("0" alone is fine). */
function isValidIpv4(ip: string): boolean {
  const parts = ip.split(".");
  if (parts.length !== 4) return false;
  return parts.every((p) => /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/.test(p));
}

/** IPv6 via the WHATWG URL parser: `http://[...]` only parses for valid
 *  literals, in both WebView2 and WKWebView. */
function isValidIpv6(ip: string): boolean {
  try {
    new URL(`http://[${ip}]/`);
    return true;
  } catch {
    return false;
  }
}

/** IP-CIDR entry: bare IP or CIDR. Returns the normalized value — bare IPs
 *  gain /32 // /128, since mihomo's IP-CIDR rejects bare IPs — or null when
 *  invalid. Prefix must fit the address family (≤32 v4 / ≤128 v6). */
function normalizeIpCidrEntry(v: string): string | null {
  const slash = v.indexOf("/");
  if (slash === -1) {
    if (isValidIpv4(v)) return `${v}/32`;
    if (isValidIpv6(v)) return `${v}/128`;
    return null;
  }
  if (v.indexOf("/", slash + 1) !== -1) return null;
  const ip = v.slice(0, slash);
  const prefix = v.slice(slash + 1);
  if (!/^\d{1,3}$/.test(prefix)) return null;
  const bits = Number(prefix);
  if (isValidIpv4(ip)) return bits <= 32 ? v : null;
  if (isValidIpv6(ip)) return bits <= 128 ? v : null;
  return null;
}

/** One invalid entry from the match-content textarea. */
interface PayloadIssue {
  index: number;
  value: string;
  kind: "domain" | "ip" | "process";
}

/** Validate batched match-content entries against the selected rule type;
 *  domain keywords are free-form and never fail. */
function validatePayloadEntries(
  entries: string[],
  type: RuleType,
): PayloadIssue[] {
  const issues: PayloadIssue[] = [];
  entries.forEach((value, index) => {
    if (type === "domain" || type === "domain_suffix") {
      if (!isValidHostnameShape(value)) issues.push({ index, value, kind: "domain" });
    } else if (type === "ip_cidr") {
      if (normalizeIpCidrEntry(value) === null) issues.push({ index, value, kind: "ip" });
    } else if (type === "process") {
      if (/[/\\:]/.test(value)) issues.push({ index, value, kind: "process" });
    }
  });
  return issues;
}

/** Builtin remote set id → the geodata matcher the Xray / mihomo generators
 *  emit instead of reading the .srs cache (and which geodata file backs it). */
const XRAY_GEODATA_SETS: Record<
  string,
  { matcher: string; dat: "geosite" | "geoip" }
> = {
  "system-geosite-cn": { matcher: "geosite:cn", dat: "geosite" },
  "system-geoip-cn": { matcher: "geoip:cn", dat: "geoip" },
  "system-geolocation-not-cn": {
    matcher: "geosite:geolocation-!cn",
    dat: "geosite",
  },
};

function fmtDatSize(bytes: number) {
  if (bytes >= 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
  return `${Math.max(1, Math.round(bytes / 1024))} KB`;
}

function fmtDatTime(unix: number | null) {
  if (!unix) return "—";
  try {
    return new Date(unix * 1000).toLocaleString();
  } catch {
    return "—";
  }
}

interface Props {
  /** Hide page chrome when embedded under Settings. */
  embedded?: boolean;
}

export function RulesPage({ embedded = false }: Props) {
  const { t } = useI18n();
  const [sets, setSets] = useState<RuleSetSummary[]>([]);
  const [viewSetId, setViewSetId] = useState<string | null>(null);
  const [rules, setRules] = useState<Rule[]>([]);
  const [filter, setFilter] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  // Seed from the cross-mount settings snapshot so re-mounting on tab switch
  // paints the persisted final directly instead of flashing the default.
  const [routeFinal, setRouteFinal] = useState<RouteFinal>(() => {
    const saved = peekSettings()?.route_final?.toLowerCase();
    return saved === "direct" || saved === "block" ? saved : "proxy";
  });
  const [finalBusy, setFinalBusy] = useState(false);
  // Geodata cores (Xray / mihomo): user-added remote .srs sets are skipped by
  // their generators — the sidebar greys them out (builtin remote sets map
  // onto geosite/geoip matchers backed by geodata files instead).
  const [geoCore, setGeoCore] = useState<"xray" | "mihomo" | null>(() => {
    const ct = peekSettings()?.core_type;
    return ct === "xray" ? "xray" : ct === "mihomo" ? "mihomo" : null;
  });
  const [geodata, setGeodata] = useState<GeodataInfo | null>(null);

  const [editOpen, setEditOpen] = useState(false);
  const [editRule, setEditRule] = useState<Rule | null>(null);
  const [ruleType, setRuleType] = useState<RuleType>("domain_suffix");
  const [payload, setPayload] = useState("");
  const [target, setTarget] = useState<RuleTarget>("proxy");
  const [pinNodeId, setPinNodeId] = useState<string>("");
  const [nodeQuery, setNodeQuery] = useState("");
  const [smartInclude, setSmartInclude] = useState("");
  const [smartExclude, setSmartExclude] = useState("");
  const [chainId, setChainId] = useState<string>("");
  const [subscriptionId, setSubscriptionId] = useState<string>("");
  const [chains, setChains] = useState<ProxyChain[]>([]);
  const [nodes, setNodes] = useState<ProxyNode[]>([]);
  const [pools, setPools] = useState<NodePool[]>([]);
  const [subscriptions, setSubscriptions] = useState<SubscriptionView[]>([]);
  const [enabled, setEnabled] = useState(true);
  const [busy, setBusy] = useState(false);

  /** New rule-set modal (window.prompt is unreliable in Tauri WebView). */
  const [newSetOpen, setNewSetOpen] = useState(false);
  const [newSetName, setNewSetName] = useState(t("rules.setNamePh"));
  const [newSetKind, setNewSetKind] = useState<"local" | "remote">("local");
  const [newSetUrl, setNewSetUrl] = useState("");
  const [newSetTarget, setNewSetTarget] = useState<SetRoutePick>("proxy");
  const [newSetNodeIds, setNewSetNodeIds] = useState<string[]>([]);
  const [newSetNodeQuery, setNewSetNodeQuery] = useState<string>("");
  const [newSetSmartInclude, setNewSetSmartInclude] = useState("");
  const [newSetSmartExclude, setNewSetSmartExclude] = useState("");
  const [newSetChainId, setNewSetChainId] = useState("");
  const [newSetSubscriptionId, setNewSetSubscriptionId] = useState("");
  const [newSetUpdateInterval, setNewSetUpdateInterval] = useState<
    "disabled" | "1h" | "12h" | "24h"
  >("disabled");
  const [newSetDnsStrategy, setNewSetDnsStrategy] =
    useState<RuleSetDnsStrategy>("remote");
  const [newSetDnsTouched, setNewSetDnsTouched] = useState(false);
  const [newSetBusy, setNewSetBusy] = useState(false);
  const [editSetTarget, setEditSetTarget] = useState<RuleSetSummary | null>(null);
  const [editSetName, setEditSetName] = useState("");
  const [editSetUrl, setEditSetUrl] = useState("");
  const [editSetUpdateInterval, setEditSetUpdateInterval] = useState<
    "disabled" | "1h" | "12h" | "24h"
  >("disabled");
  const [editSetDnsStrategy, setEditSetDnsStrategy] =
    useState<RuleSetDnsStrategy>("remote");
  /** Whole-set route (merged in from the former "batch set routes" dialog).
   *  Initialized to the set's *current* strategy on open, so the picker
   *  always shows what's actually in effect. "mixed" is a display-only
   *  sentinel for RuleSetStrategy's per-rule "smart" strategy — it is not a
   *  settable RuleTarget, so it can never be the value the user picked. */
  const [editSetRouteTarget, setEditSetRouteTarget] = useState<RuleTarget | "mixed">("proxy");
  /** Full node selection for the edit modal's 指定 picker: 1 pick = classic
   *  single pin, 2+ = whole-set explicit pool. */
  const [editSetNodeIds, setEditSetNodeIds] = useState<string[]>([]);
  const [editSetNodeQuery, setEditSetNodeQuery] = useState("");
  const [editSetSmartInclude, setEditSetSmartInclude] = useState("");
  const [editSetSmartExclude, setEditSetSmartExclude] = useState("");
  const [editSetChainId, setEditSetChainId] = useState("");
  const [editSetChainQuery, setEditSetChainQuery] = useState("");
  const [editSetSubscriptionId, setEditSetSubscriptionId] = useState("");
  const [editSetBusy, setEditSetBusy] = useState(false);
  /** Row ⋮ menu open for this rule id */
  const [menuRuleId, setMenuRuleId] = useState<string | null>(null);
  /** Direction of the open row ⋮ menu — decided per open via rowMenuOpensDown. */
  const [menuRowDown, setMenuRowDown] = useState(false);
  /** Rule-set card ⋮ menu open for this set id. */
  const [menuSetId, setMenuSetId] = useState<string | null>(null);
  const [remoteBusyIds, setRemoteBusyIds] = useState<Set<string>>(new Set());
  /** Rule-set ids with a background enable/disable restart in flight. */
  const [togglingIds, setTogglingIds] = useState<Set<string>>(new Set());
  const toggleGenRef = useRef<Map<string, number>>(new Map());
  const togglePrevRef = useRef<Map<string, boolean>>(new Map());
  const [remotePage, setRemotePage] = useState<RemoteRulePage | null>(null);
  const [remotePageIndex, setRemotePageIndex] = useState(0);
  const [remoteRulesLoading, setRemoteRulesLoading] = useState(false);
  const [remoteRulesError, setRemoteRulesError] = useState<string | null>(null);
  /** Remote contents are NOT parsed on select — only after the user clicks
   *  "parse & show" (per set selection; resets when switching sets). */
  const [remoteParsed, setRemoteParsed] = useState(false);
  const setsRef = useRef(sets);
  setsRef.current = sets;
  const persistLockRef = useRef(false);

  const reloadSets = useCallback(async () => {
    const list = await listRuleSets();
    setSets(list);
    const preferred =
      list.find((s) => s.enabled)?.id ?? list[0]?.id ?? null;
    setViewSetId((prev) =>
      prev && list.some((set) => set.id === prev) ? prev : preferred,
    );
    return { list, preferred };
  }, []);

  const reloadRouteFinal = useCallback(async () => {
    try {
      const s = await getSettings();
      const rf = (s.route_final ?? "proxy").toLowerCase();
      if (rf === "direct" || rf === "block" || rf === "proxy") {
        setRouteFinal(rf);
      }
      {
        const ct = s.core_type ?? "singbox";
        setGeoCore(ct === "xray" ? "xray" : ct === "mihomo" ? "mihomo" : null);
      }
    } catch {
      /* keep default */
    }
  }, []);

  // Geodata cores: card state (file presence/size/mtime), per-kind pair.
  useEffect(() => {
    if (!geoCore) return;
    let disposed = false;
    void refreshGeodata(false, geoCore)
      .then((info) => {
        if (!disposed) setGeodata(info);
      })
      .catch(() => undefined);
    return () => {
      disposed = true;
    };
  }, [geoCore]);

  const onRouteFinalChange = async (next: RouteFinal) => {
    if (next === routeFinal || finalBusy) return;
    setFinalBusy(true);
    setError(null);
    try {
      const s = await updateSettings({ routeFinal: next });
      const rf = (s.route_final ?? next).toLowerCase();
      setRouteFinal(
        rf === "direct" || rf === "block" || rf === "proxy" ? rf : next,
      );
    } catch (e) {
      setError(String(e));
    } finally {
      setFinalBusy(false);
    }
  };

  const reloadRules = useCallback(async (setId: string | null) => {
    if (!setId) {
      setRules([]);
      return;
    }
    const set = await getRuleSet(setId);
    setRules([...set.rules].sort((a, b) => a.ord - b.ord));
  }, []);

  const reload = useCallback(async () => {
    setError(null);
    try {
      await reloadRouteFinal();
      const { list, preferred } = await reloadSets();
      const sid = viewSetId && list.some((set) => set.id === viewSetId)
        ? viewSetId
        : preferred;
      if (sid) {
        setViewSetId(sid);
        await reloadRules(sid);
      }
    } catch (e) {
      setError(typeof e === "string" ? e : String(e));
    } finally {
      setLoading(false);
    }
  }, [reloadSets, reloadRules, reloadRouteFinal, viewSetId]);

  useEffect(() => {
    void reload();
    void ensureNodesLoaded();
    // Without this, every remount (settings-tab switch) starts with an empty
    // chain list and chain-target rules flash/permanently render as "stale"
    // until some editor modal happens to call ensureChainsLoaded().
    void ensureChainsLoaded();
    // Same for subscriptions: subscription-pool sets would flash as "stale".
    void ensureSubscriptionsLoaded();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (viewSetId) void reloadRules(viewSetId);
  }, [viewSetId, reloadRules]);

  useEffect(() => {
    if (!menuRuleId && !menuSetId) return;
    function onDocPointerDown(e: PointerEvent) {
      const t = e.target as HTMLElement | null;
      if (t?.closest?.("[data-rule-menu], [data-ruleset-menu]")) return;
      setMenuRuleId(null);
      setMenuSetId(null);
    }
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape") {
        setMenuRuleId(null);
        setMenuSetId(null);
      }
    }
    document.addEventListener("pointerdown", onDocPointerDown, true);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("pointerdown", onDocPointerDown, true);
      document.removeEventListener("keydown", onKey);
    };
  }, [menuRuleId, menuSetId]);

  useEffect(() => {
    // RulesPage remounts on every settings-tab switch; if it unmounts before
    // listen() resolves, dispose immediately — otherwise the listener (and
    // its closure over this page's setters) leaks onto the global bus.
    let disposed = false;
    let unlisten: (() => void) | undefined;
    void listen<{ id: string; status: string; error?: string | null }>(
      "remote-rule-set-status",
      (event) => {
        const { id, status, error: downloadError } = event.payload;
        setRemoteBusyIds((current) => {
          const next = new Set(current);
          if (status === "downloading") next.add(id);
          else next.delete(id);
          return next;
        });
        if (status === "error" && downloadError) setError(downloadError);
        void reloadSets();
      },
    ).then((dispose) => {
      if (disposed) dispose();
      else unlisten = dispose;
    });
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [reloadSets]);

  useEffect(() => {
    let disposed = false;
    let unlisten: (() => void) | undefined;
    void listen<{
      id: string;
      enabled: boolean;
      status: "restarting" | "ready" | "error";
      error?: string | null;
    }>("rule-set-apply-status", (event) => {
      const { id, status, error: applyError } = event.payload;

      if (status === "restarting") {
        setTogglingIds((cur) => new Set(cur).add(id));
        return;
      }

      setTogglingIds((cur) => {
        const next = new Set(cur);
        next.delete(id);
        return next;
      });

      if (status === "ready") {
        void reloadSets();
        return;
      }

      // status === "error": roll back the switch to its pre-click value.
      // The store write already succeeded — only the visual state reverts.
      const prev = togglePrevRef.current.get(id);
      if (prev !== undefined) {
        setSets((list) =>
          list.map((s) => (s.id === id ? { ...s, enabled: prev } : s)),
        );
      }
      setError(applyError ?? t("rules.restartFailed"));
    }).then((dispose) => {
      if (disposed) dispose();
      else unlisten = dispose;
    });
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [reloadSets]);

  const filtered = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return rules;
    return rules.filter(
      (r) =>
        r.payload.toLowerCase().includes(q) ||
        r.type.toLowerCase().includes(q) ||
        ruleTypeLabel(r.type).toLowerCase().includes(q) ||
        r.target.toLowerCase().includes(q) ||
        (r.node_name ?? "").toLowerCase().includes(q) ||
        (r.subscription_name ?? "").toLowerCase().includes(q) ||
        (r.smart_include ?? []).some((k) => k.toLowerCase().includes(q)) ||
        (r.smart_exclude ?? []).some((k) => k.toLowerCase().includes(q)),
    );
  }, [rules, filter]);

  const nodeById = useMemo(() => {
    const m = new Map<string, ProxyNode>();
    for (const n of nodes) m.set(n.id, n);
    return m;
  }, [nodes]);

  const chainById = useMemo(() => {
    const m = new Map<string, ProxyChain>();
    for (const c of chains) m.set(c.id, c);
    return m;
  }, [chains]);

  const subscriptionById = useMemo(() => {
    const m = new Map<string, SubscriptionView>();
    for (const s of subscriptions) m.set(s.id, s);
    return m;
  }, [subscriptions]);

  /** Profiles that feed nodes into the config — the only ones a
   *  subscription pool can draw from (custom configs carry no nodes). */
  const nodeSubscriptions = useMemo(
    () => subscriptions.filter((s) => s.source_kind !== "custom"),
    [subscriptions],
  );

  /** Nodes of one subscription that are in the running config — the exact
   *  member set of its pool (`listAllNodes` already limits itself to enabled
   *  subscriptions the current core can serve). */
  function countSubscriptionNodes(id: string): number {
    return id ? nodes.filter((n) => n.subscription_id === id).length : 0;
  }

  const filteredNodes = useMemo(() => {
    const q = nodeQuery.trim().toLowerCase();
    if (!q) return nodes;
    return nodes.filter(
      (n) =>
        n.name.toLowerCase().includes(q) ||
        n.server.toLowerCase().includes(q) ||
        n.protocol.toLowerCase().includes(q),
    );
  }, [nodes, nodeQuery]);

  /** Node list for the new-set modal's picker. */
  const newSetFilteredNodes = useMemo(() => {
    const q = newSetNodeQuery.trim().toLowerCase();
    if (!q) return nodes;
    return nodes.filter(
      (n) =>
        n.name.toLowerCase().includes(q) ||
        n.server.toLowerCase().includes(q) ||
        n.protocol.toLowerCase().includes(q),
    );
  }, [nodes, newSetNodeQuery]);

  /** New-set picker rows: picked nodes pinned to the top. */
  const newSetPickerNodes = useMemo(
    () => pinPickedFirst(nodes, newSetFilteredNodes, newSetNodeIds),
    [nodes, newSetFilteredNodes, newSetNodeIds],
  );

  /** Node list for the edit-set modal's route-picker (own query). */
  const editSetFilteredNodes = useMemo(() => {
    const q = editSetNodeQuery.trim().toLowerCase();
    if (!q) return nodes;
    return nodes.filter(
      (n) =>
        n.name.toLowerCase().includes(q) ||
        n.server.toLowerCase().includes(q) ||
        n.protocol.toLowerCase().includes(q),
    );
  }, [nodes, editSetNodeQuery]);

  /** Edit-set picker rows: picked nodes pinned to the top. */
  const editSetPickerNodes = useMemo(
    () => pinPickedFirst(nodes, editSetFilteredNodes, editSetNodeIds),
    [nodes, editSetFilteredNodes, editSetNodeIds],
  );

  /** Chain list for the edit-set modal's route-picker (own query). */
  const editSetFilteredChains = useMemo(() => {
    const q = editSetChainQuery.trim().toLowerCase();
    if (!q) return chains;
    return chains.filter((c) => c.name.toLowerCase().includes(q));
  }, [chains, editSetChainQuery]);

  /** Split by whitespace (spaces / tabs / newlines). */
  function parseKeywords(raw: string): string[] {
    return raw
      .split(/\s+/)
      .map((s) => s.trim())
      .filter(Boolean);
  }

  /** Toggle one id in a multi-pick selection. */
  function toggleInList(list: string[], id: string): string[] {
    return list.includes(id) ? list.filter((x) => x !== id) : [...list, id];
  }

  /** Picker row order for a multi-pick node list: picked rows pinned to the
   *  top (in natural list order, regardless of the search query — the
   *  selection stays reviewable while searching), then the query-matched
   *  unpicked rows. */
  function pinPickedFirst(all: ProxyNode[], filtered: ProxyNode[], picked: string[]): ProxyNode[] {
    const top = all.filter((n) => picked.includes(n.id));
    const rest = filtered.filter((n) => !picked.includes(n.id));
    return [...top, ...rest];
  }

  /** A set's current node picks as one selection list: explicit pool members
   *  when stored, else the legacy single pin (empty when unpinned). */
  function setNodeSelection(s: RuleSetSummary): string[] {
    if ((s.node_ids?.length ?? 0) >= 2) return [...(s.node_ids ?? [])];
    return s.node_id ? [s.node_id] : [];
  }

  function sameIdSet(a: string[], b: string[]): boolean {
    const na = [...new Set(a)].sort();
    const nb = [...new Set(b)].sort();
    return na.length === nb.length && na.every((x, i) => x === nb[i]);
  }

  /** Keywords present in both the whitelist and the blacklist (conflict).
   *  Computed for keyword pools and for the compound route (subscription +
   *  keyword narrowing) alike. */
  function keywordOverlap(include: string[], exclude: string[]): string[] {
    const out: string[] = [];
    for (const a of include) {
      const al = a.toLowerCase();
      if (exclude.some((b) => b.toLowerCase() === al) && !out.some((x) => x.toLowerCase() === al)) {
        out.push(a);
      }
    }
    return out;
  }

  const newSetKeywordOverlap = useMemo(
    () =>
      newSetTarget === "filter" || newSetTarget === "subscription"
        ? keywordOverlap(parseKeywords(newSetSmartInclude), parseKeywords(newSetSmartExclude))
        : [],
    [newSetTarget, newSetSmartInclude, newSetSmartExclude],
  );

  const editSetKeywordOverlap = useMemo(
    () =>
      editSetRouteTarget === "smart" || editSetRouteTarget === "subscription"
        ? keywordOverlap(parseKeywords(editSetSmartInclude), parseKeywords(editSetSmartExclude))
        : [],
    [editSetRouteTarget, editSetSmartInclude, editSetSmartExclude],
  );

  const smartKeywordOverlap = useMemo(
    () =>
      target === "smart" || target === "subscription"
        ? keywordOverlap(parseKeywords(smartInclude), parseKeywords(smartExclude))
        : [],
    [target, smartInclude, smartExclude],
  );

  /** Batched match-content entries + live per-entry validation for the
   *  textarea (whitespace-separated, see parsePayloadEntries). */
  const payloadEntries = useMemo(() => parsePayloadEntries(payload), [payload]);
  const payloadIssues = useMemo(
    () => validatePayloadEntries(payloadEntries, ruleType),
    [payloadEntries, ruleType],
  );
  /** Editing keeps single-entry semantics; batch is an add-time feature. */
  const payloadEditMulti = editRule !== null && payloadEntries.length > 1;

  /** URL suggestion for the first entry that still looks like a pasted URL,
   *  kept with its index so the replace button only rewrites that entry. */
  const payloadSuggestion = useMemo(() => {
    for (let i = 0; i < payloadEntries.length; i++) {
      const value = suggestPayloadFromUrl(payloadEntries[i], ruleType);
      if (value) return { index: i, value };
    }
    return null;
  }, [payloadEntries, ruleType]);

  /** Node count matching include/exclude keyword filters. Same semantics as
   *  the backend pool: blacklist OR skips, whitelist OR allows, empty
   *  whitelist = every node. */
  function countKeywordMatches(
    list: ProxyNode[],
    include: string[],
    exclude: string[],
  ): number {
    return list.filter((n) => {
      const name = n.name.toLowerCase();
      // Blacklist OR: any hit → skip
      if (exclude.some((k) => name.includes(k.toLowerCase()))) return false;
      // Whitelist OR: empty = allow all; else any hit allows
      if (include.length === 0) return true;
      return include.some((k) => name.includes(k.toLowerCase()));
    }).length;
  }

  const smartMatchCount = useMemo(
    () =>
      target === "smart"
        ? countKeywordMatches(nodes, parseKeywords(smartInclude), parseKeywords(smartExclude))
        : 0,
    [target, smartInclude, smartExclude, nodes],
  );

  const newSetSmartMatchCount = useMemo(
    () =>
      newSetTarget === "filter"
        ? countKeywordMatches(
            nodes,
            parseKeywords(newSetSmartInclude),
            parseKeywords(newSetSmartExclude),
          )
        : 0,
    [newSetTarget, newSetSmartInclude, newSetSmartExclude, nodes],
  );

  const editSetSmartMatchCount = useMemo(
    () =>
      editSetRouteTarget === "smart"
        ? countKeywordMatches(
            nodes,
            parseKeywords(editSetSmartInclude),
            parseKeywords(editSetSmartExclude),
          )
        : 0,
    [editSetRouteTarget, editSetSmartInclude, editSetSmartExclude, nodes],
  );

  /** Nodes left in one subscription after the keyword filters — the exact
   *  member set of a compound (subscription + whitelist) pool. `null` while
   *  no subscription is picked or no keyword is given (then the subscription
   *  picker's own count already says everything). */
  function countSubscriptionKeywordMatches(
    subscriptionId: string,
    include: string[],
    exclude: string[],
  ): number | null {
    if (!subscriptionId || (include.length === 0 && exclude.length === 0)) return null;
    return countKeywordMatches(
      nodes.filter((n) => n.subscription_id === subscriptionId),
      include,
      exclude,
    );
  }

  const smartSubscriptionMatchCount = useMemo(
    () =>
      target === "subscription"
        ? countSubscriptionKeywordMatches(
            subscriptionId,
            parseKeywords(smartInclude),
            parseKeywords(smartExclude),
          )
        : null,
    [target, subscriptionId, smartInclude, smartExclude, nodes],
  );

  const newSetSubscriptionMatchCount = useMemo(
    () =>
      newSetTarget === "subscription"
        ? countSubscriptionKeywordMatches(
            newSetSubscriptionId,
            parseKeywords(newSetSmartInclude),
            parseKeywords(newSetSmartExclude),
          )
        : null,
    [newSetTarget, newSetSubscriptionId, newSetSmartInclude, newSetSmartExclude, nodes],
  );

  const editSetSubscriptionMatchCount = useMemo(
    () =>
      editSetRouteTarget === "subscription"
        ? countSubscriptionKeywordMatches(
            editSetSubscriptionId,
            parseKeywords(editSetSmartInclude),
            parseKeywords(editSetSmartExclude),
          )
        : null,
    [editSetRouteTarget, editSetSubscriptionId, editSetSmartInclude, editSetSmartExclude, nodes],
  );

  /** Compact keyword summary of a pool — `+a -b`, the same shorthand the
   *  per-rule pills use. Empty when the pool carries no keyword. */
  function keywordSummary(include?: string[] | null, exclude?: string[] | null): string {
    return [
      ...(include ?? []).filter(Boolean).map((k) => `+${k}`),
      ...(exclude ?? []).filter(Boolean).map((k) => `-${k}`),
    ].join(" ");
  }

  /** Human labels for the selected chain's hops (node / pool names), shown as
   *  a route stepper under the chain picker. */
  const editSetChainHopLabels = useMemo(() => {
    if (editSetRouteTarget !== "chain") return null;
    const chain = chains.find((c) => c.id === editSetChainId);
    if (!chain) return null;
    const label = (hop: ChainHop) =>
      hop.kind === "node"
        ? (nodes.find((n) => n.id === hop.node_id)?.name ??
          `#${hop.node_id.slice(0, 6)}`)
        : (pools.find((p) => p.id === hop.pool_id)?.name ??
          `#${hop.pool_id.slice(0, 6)}`);
    return chain.hops.map(label);
  }, [editSetRouteTarget, editSetChainId, chains, nodes, pools]);

  // Keep the DNS field in step with the route-derived recommendation until
  // the user explicitly overrides it in this dialog session.
  useEffect(() => {
    if (newSetDnsTouched) return;
    const recommended = recommendedDnsStrategy(newSetTarget);
    if (recommended) setNewSetDnsStrategy(recommended);
  }, [newSetTarget, newSetDnsTouched]);

  const viewSet = sets.find((s) => s.id === viewSetId);

  /** The single target a uniform set enforces per rule. Mixed (smart) sets
   *  keep per-rule decisions (null); Filter sets express it as `smart`. */
  const setUniformTarget: RuleTarget | null =
    viewSet?.strategy === "smart"
      ? null
      : viewSet?.strategy === "filter"
        ? "smart"
        : ((viewSet?.strategy ?? "proxy") as RuleTarget);

  /** Plain sets stay uniform: a per-rule target different from the set
   *  strategy must live in a Mixed (smart) set — the editor guides the
   *  conversion instead of saving a silently-diverging rule. */
  const plainDiverged =
    !!viewSet && setUniformTarget !== null && target !== setUniformTarget;

  useEffect(() => {
    setRemotePageIndex(0);
    setRemoteParsed(false);
  }, [viewSetId]);

  useEffect(() => {
    if (!remoteParsed || !viewSet?.remote?.local_path) {
      setRemotePage(null);
      setRemoteRulesError(null);
      setRemoteRulesLoading(false);
      return;
    }
    let cancelled = false;
    const timer = window.setTimeout(() => {
      setRemoteRulesLoading(true);
      setRemoteRulesError(null);
      void listRemoteRuleItems(
        viewSet.id,
        remotePageIndex * REMOTE_PAGE_SIZE,
        REMOTE_PAGE_SIZE,
        filter,
      )
        .then((page) => {
          if (cancelled) return;
          if (page.total > 0 && page.items.length === 0 && remotePageIndex > 0) {
            setRemotePageIndex(0);
            return;
          }
          setRemotePage(page);
          if (!filter.trim()) {
            setSets((current) =>
              current.map((set) =>
                set.id === viewSet.id ? { ...set, rule_count: page.total } : set,
              ),
            );
          }
        })
        .catch((err) => {
          if (!cancelled) setRemoteRulesError(String(err));
        })
        .finally(() => {
          if (!cancelled) setRemoteRulesLoading(false);
        });
    }, 180);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [filter, remotePageIndex, remoteParsed, viewSet?.id, viewSet?.remote?.local_path]);

  const targetOpts: { value: RuleTarget; label: string }[] = useMemo(
    () => [
      { value: "proxy", label: t("rules.targetProxy") },
      { value: "direct", label: t("rules.targetDirect") },
      { value: "block", label: t("rules.targetBlock") },
      { value: "node", label: t("rules.targetNode") },
      { value: "smart", label: t("rules.targetSmart") },
      { value: "chain", label: t("rules.targetChain") },
      { value: "subscription", label: t("rules.targetSubscription") },
    ],
    [t],
  );

  const typeOpts: { value: RuleType; label: string }[] = useMemo(
    () => [
      { value: "domain_suffix", label: t("rules.typeDomainSuffix") },
      { value: "domain", label: t("rules.typeDomain") },
      { value: "domain_keyword", label: t("rules.typeDomainKeyword") },
      { value: "ip_cidr", label: t("rules.typeIpCidr") },
      { value: "process", label: t("rules.typeProcess") },
    ],
    [t],
  );

  /** Localized rule-type label; unknown kinds (e.g. from remote files)
   *  fall back to the raw value. */
  function ruleTypeLabel(type: string): string {
    return type === "domain_suffix"
      ? t("rules.typeDomainSuffix")
      : type === "domain"
        ? t("rules.typeDomain")
        : type === "domain_keyword"
          ? t("rules.typeDomainKeyword")
          : type === "ip_cidr"
            ? t("rules.typeIpCidr")
            : type === "process"
              ? t("rules.typeProcess")
              : type;
  }

  /** Localized set-strategy / DNS-strategy labels (no raw English in UI). */
  function strategyLabel(s: string): string {
    return s === "proxy"
      ? t("rules.targetProxy")
      : s === "direct"
        ? t("rules.targetDirect")
        : s === "block"
          ? t("rules.targetBlock")
          : s === "node"
            ? t("rules.strategyNode")
            : s === "filter"
              ? t("rules.strategyFilter")
              : s === "subscription"
                ? t("rules.strategySubscription")
                : s === "chain"
                  ? t("rules.targetChain")
                  : t("rules.strategySmart");
  }

  /** Whether editSetRouteTarget-and-friends actually differ from the set's
   *  current route (order-insensitive for keyword lists). Used to skip the
   *  batch re-apply (and the restart it triggers) when nothing changed. */
  function editSetRouteUnchanged(s: RuleSetSummary): boolean {
    if (editSetRouteTarget === "mixed") return true;
    const currentAsTarget =
      s.strategy === "smart" ? "mixed" : s.strategy === "filter" ? "smart" : s.strategy;
    if (editSetRouteTarget !== currentAsTarget) return false;
    const sameSet = (a: string[], b: string[]) => {
      const na = [...new Set(a.map((x) => x.toLowerCase()))].sort();
      const nb = [...new Set(b.map((x) => x.toLowerCase()))].sort();
      return na.length === nb.length && na.every((x, i) => x === nb[i]);
    };
    switch (editSetRouteTarget) {
      case "node":
        return sameIdSet(editSetNodeIds, setNodeSelection(s));
      case "smart":
        return (
          sameSet(parseKeywords(editSetSmartInclude), s.smart_include ?? []) &&
          sameSet(parseKeywords(editSetSmartExclude), s.smart_exclude ?? [])
        );
      case "chain":
        return editSetChainId === (s.chain_id ?? "");
      case "subscription":
        // Subscription and its optional keyword narrowing both have to match.
        return (
          editSetSubscriptionId === (s.subscription_id ?? "") &&
          sameSet(parseKeywords(editSetSmartInclude), s.smart_include ?? []) &&
          sameSet(parseKeywords(editSetSmartExclude), s.smart_exclude ?? [])
        );
      default:
        return true;
    }
  }

  /** Whether ANY editable field of the edit-set modal differs from the set's
   *  stored values — gates the Save button so a no-op edit can't be saved
   *  (and can't trigger the route-reapply/restart hidden behind it). */
  function editSetHasChanges(): boolean {
    const s = editSetTarget;
    if (!s) return false;
    if (editSetName.trim() !== s.name) return true;
    if (s.remote) {
      if (editSetUrl.trim() !== s.remote.url) return true;
      const stored = s.remote.update_interval;
      const normalized =
        stored === "1h" || stored === "12h" || stored === "24h" ? stored : "disabled";
      if (editSetUpdateInterval !== normalized) return true;
    }
    if (editSetDnsStrategy !== s.dns_strategy) return true;
    return !editSetRouteUnchanged(s);
  }

  function dnsStrategyLabel(s: string): string {
    return s === "local"
      ? t("dns.finalLocal")
      : s === "domestic"
        ? t("dns.finalDomestic")
        : t("dns.finalRemote");
  }

  /** Mirrors the backend's `RuleSetStrategy::recommended_dns_strategy` so the
   *  new-set dialog can preview the default before creation. `null` for
   *  Block, which has no editable DNS policy (always DNS reject). */
  function recommendedDnsStrategy(target: SetRoutePick): RuleSetDnsStrategy | null {
    return target === "direct" ? "local" : target === "block" ? null : "remote";
  }

  /** Per-rule target valid under the current set: advanced sets (mixed /
   *  node / filter / subscription) allow the advanced targets — the
   *  whole-set pin, keywords or subscription fill in any per-rule blanks at
   *  build time; plain sets are limited to proxy/direct/block. */
  function clampTargetForSet(target: RuleTarget): RuleTarget {
    if (
      viewSet?.strategy === "smart" ||
      viewSet?.strategy === "node" ||
      viewSet?.strategy === "filter" ||
      viewSet?.strategy === "subscription"
    ) {
      return target;
    }
    return target === "proxy" || target === "direct" || target === "block"
      ? target
      : ((viewSet?.strategy ?? "proxy") as RuleTarget);
  }

  /** Per-rule editor options under the current set: mixed sets unlock every
   *  target; node / filter / subscription sets add their own
   *  follow-the-set target to the plain trio; plain sets stay at
   *  proxy/direct/block. */
  const editorTargetOpts: { value: RuleTarget; label: string }[] = useMemo(() => {
    const base = targetOpts.slice(0, 3);
    const s = viewSet?.strategy;
    if (s === "smart") return targetOpts;
    if (s === "node") return [...base, targetOpts[3]];
    if (s === "filter") return [...base, targetOpts[4]];
    if (s === "subscription") return [...base, targetOpts[6]];
    return base;
  }, [viewSet?.strategy, targetOpts]);

  function targetLabel(r: Rule): { text: string; stale: boolean; cls: string } {
    if (r.target === "smart") {
      const parts: string[] = [t("rules.smartLabel")];
      const inc = (r.smart_include ?? []).filter(Boolean);
      const exc = (r.smart_exclude ?? []).filter(Boolean);
      if (inc.length) {
        parts.push(t("rules.smartLabelInc", { k: inc.join("/") }));
      }
      if (exc.length) {
        parts.push(t("rules.smartLabelExc", { k: exc.join("/") }));
      }
      return { text: parts.join(" · "), stale: false, cls: "target-smart" };
    }
    if (r.target === "chain") {
      const id = r.chain_id ?? "";
      const live = id ? chainById.get(id) : undefined;
      if (live) {
        return { text: live.name, stale: false, cls: "target-chain" };
      }
      const was = r.chain_name?.trim() || id || "—";
      return {
        text: t("rules.chainStaleLabel", { name: was }),
        stale: true,
        cls: "target-stale",
      };
    }
    if (r.target === "subscription") {
      const id = r.subscription_id ?? "";
      const live = id ? subscriptionById.get(id) : undefined;
      if (live) {
        // A compound rule (subscription + keywords) shows its narrowing the
        // same way a keyword pool does.
        const parts = [t("rules.subscriptionLabel", { name: live.name })];
        const inc = (r.smart_include ?? []).filter(Boolean);
        const exc = (r.smart_exclude ?? []).filter(Boolean);
        if (inc.length) {
          parts.push(t("rules.smartLabelInc", { k: inc.join("/") }));
        }
        if (exc.length) {
          parts.push(t("rules.smartLabelExc", { k: exc.join("/") }));
        }
        return {
          text: parts.join(" · "),
          stale: false,
          cls: "target-subscription",
        };
      }
      const was = r.subscription_name?.trim() || id || "—";
      return {
        text: t("rules.subscriptionStaleLabel", { name: was }),
        stale: true,
        cls: "target-stale",
      };
    }
    if (r.target !== "node") {
      const text =
        r.target === "proxy"
          ? t("rules.targetProxy")
          : r.target === "direct"
            ? t("rules.targetDirect")
            : r.target === "block"
              ? t("rules.targetBlock")
              : r.target;
      return { text, stale: false, cls: `target-${r.target}` };
    }
    const id = r.node_id ?? "";
    const live = id ? nodeById.get(id) : undefined;
    if (live) {
      return { text: live.name, stale: false, cls: "target-node" };
    }
    const was = r.node_name?.trim() || id || "—";
    return {
      text: t("rules.nodeStaleLabel", { name: was }),
      stale: true,
      cls: "target-stale",
    };
  }

  async function ensureNodesLoaded() {
    try {
      const list = await listAllNodes();
      setNodes(list);
    } catch {
      setNodes([]);
    }
  }

  async function ensureChainsLoaded() {
    try {
      const list = await listChains();
      setChains(list);
    } catch {
      setChains([]);
    }
  }

  /** Subscriptions, for the subscription-pool pickers and the stale check. */
  async function ensureSubscriptionsLoaded() {
    try {
      const list = await listSubscriptions();
      setSubscriptions(list);
    } catch {
      setSubscriptions([]);
    }
  }

  /** Node pools, for resolving chain-hop labels in the edit-set modal. */
  async function ensurePoolsLoaded() {
    try {
      const list = await listPools();
      setPools(list);
    } catch {
      setPools([]);
    }
  }

  function openCreate() {
    setEditRule(null);
    setRuleType("domain_suffix");
    setPayload("");
    // Uniform sets start at their own target (node sets prefill the whole-set
    // pin; filter-set keywords stay empty and inherit the set filters).
    setTarget(setUniformTarget ?? "proxy");
    setPinNodeId(viewSet?.strategy === "node" ? (viewSet.node_id ?? "") : "");
    setNodeQuery("");
    setSmartInclude("");
    setSmartExclude("");
    setChainId("");
    setSubscriptionId(viewSet?.strategy === "subscription" ? (viewSet.subscription_id ?? "") : "");
    setEnabled(true);
    setEditOpen(true);
    void ensureNodesLoaded();
    void ensureChainsLoaded();
    void ensureSubscriptionsLoaded();
  }

  function openEdit(r: Rule) {
    setEditRule(r);
    setRuleType(r.type);
    setPayload(r.payload);
    setTarget(clampTargetForSet(r.target));
    setPinNodeId(r.node_id ?? "");
    setNodeQuery("");
    setSmartInclude((r.smart_include ?? []).join(" "));
    setSmartExclude((r.smart_exclude ?? []).join(" "));
    setChainId(r.chain_id ?? "");
    setSubscriptionId(r.subscription_id ?? "");
    setEnabled(r.enabled);
    setEditOpen(true);
    void ensureNodesLoaded();
    void ensureChainsLoaded();
    void ensureSubscriptionsLoaded();
  }

  /** Save (button-only — the form itself never submits). One textarea entry
   *  = one rule: entries are saved sequentially so the backend's max-ord+10
   *  assignment keeps the typed order, duplicates collapse onto the same
   *  content-addressed rule id, and the 500ms rule-apply debounce merges
   *  everything into a single core restart. */
  async function doSave() {
    if (!viewSetId || plainDiverged) return;
    // Defensive: the save button is already disabled while any of these hold.
    if (payloadEntries.length === 0 || payloadIssues.length > 0 || payloadEditMulti) return;
    // Smart sets honor the full target list; plain sets honor the per-rule
    // proxy/direct/block choice (the builder routes each rule separately).
    const effectiveTarget = clampTargetForSet(target);
    if (effectiveTarget === "node" && !pinNodeId.trim()) {
      setError(t("rules.needNode"));
      return;
    }
    if (
      (effectiveTarget === "smart" || effectiveTarget === "subscription") &&
      smartKeywordOverlap.length > 0
    ) {
      setError(
        t("rules.smartKeywordConflict", { k: smartKeywordOverlap.join("、") }),
      );
      return;
    }
    if (effectiveTarget === "chain" && !chainId.trim()) {
      setError(t("rules.needChain"));
      return;
    }
    if (effectiveTarget === "subscription" && !subscriptionId.trim()) {
      setError(t("rules.needSubscription"));
      return;
    }
    // Order-preserving dedupe + per-type normalization (bare IPs → CIDR).
    const entries = [
      ...new Set(
        ruleType === "ip_cidr"
          ? payloadEntries.map(normalizeIpCidrEntry).filter((v): v is string => v !== null)
          : payloadEntries,
      ),
    ];
    // Keywords are the pool itself for `smart` and an optional narrowing for
    // `subscription` (the compound route).
    const withKeywords = effectiveTarget === "smart" || effectiveTarget === "subscription";
    setBusy(true);
    setError(null);
    try {
      for (const entry of entries) {
        await saveRule({
          setId: viewSetId,
          id: editRule?.id ?? null,
          ruleType,
          payload: entry,
          target: effectiveTarget,
          ord: editRule?.ord ?? null,
          enabled,
          nodeId: effectiveTarget === "node" ? pinNodeId : null,
          smartInclude: withKeywords ? parseKeywords(smartInclude) : null,
          smartExclude: withKeywords ? parseKeywords(smartExclude) : null,
          chainId: effectiveTarget === "chain" ? chainId : null,
          subscriptionId: effectiveTarget === "subscription" ? subscriptionId : null,
        });
      }
      setEditOpen(false);
      await reloadRules(viewSetId);
      await reloadSets();
      void ensureNodesLoaded();
    } catch (err) {
      setError(typeof err === "string" ? err : String(err));
    } finally {
      setBusy(false);
    }
  }

  function nextToggleGen(id: string) {
    const g = (toggleGenRef.current.get(id) ?? 0) + 1;
    toggleGenRef.current.set(id, g);
    return g;
  }

  async function onToggleSet(id: string, nextEnabled: boolean) {
    const current = sets.find((s) => s.id === id);
    if (!current || current.enabled === nextEnabled) return;
    // Empty sets cannot be enabled (the backend rejects it too).
    if (nextEnabled && current.rule_count === 0) return;

    const prevEnabled = current.enabled;
    const gen = nextToggleGen(id);
    togglePrevRef.current.set(id, prevEnabled);

    // Optimistic: flip the switch immediately, restart happens in the
    // background (see the `rule-set-apply-status` listener below).
    setSets((list) =>
      list.map((s) => (s.id === id ? { ...s, enabled: nextEnabled } : s)),
    );
    setTogglingIds((cur) => new Set(cur).add(id));
    setError(null);

    try {
      await setRuleSetEnabled(id, nextEnabled); // resolves once persisted, not once restarted
    } catch (err) {
      // Only the latest click for this id should roll back / clear pending.
      if (toggleGenRef.current.get(id) === gen) {
        setSets((list) =>
          list.map((s) => (s.id === id ? { ...s, enabled: prevEnabled } : s)),
        );
        setTogglingIds((cur) => {
          const next = new Set(cur);
          next.delete(id);
          return next;
        });
        setError(typeof err === "string" ? err : String(err));
      }
    }
  }

  /** Convert a plain set to Mixed from the rule editor. Flip-to-smart keeps
   *  every rule's current target (the uniform base), so only the rule being
   *  edited ends up diverging; the editor stays open with all per-rule
   *  targets unlocked. */
  async function onConvertToSmart() {
    if (!viewSetId || busy) return;
    setBusy(true);
    setError(null);
    try {
      await setRuleSetStrategy(viewSetId, "smart");
      await Promise.all([reloadSets(), reloadRules(viewSetId)]);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function onResetAllBuiltin() {
    if (!confirm(t("rules.resetAllBuiltinConfirm"))) return;
    setBusy(true);
    setError(null);
    try {
      await resetBuiltinRuleSet();
      setViewSetId(null);
      await reload();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }

  function openNewSet() {
    setNewSetName(t("rules.setNamePh"));
    setNewSetKind("local");
    setNewSetUrl("");
    setNewSetTarget("proxy");
    setNewSetNodeIds([]);
    setNewSetNodeQuery("");
    setNewSetSmartInclude("");
    setNewSetSmartExclude("");
    setNewSetChainId("");
    setNewSetSubscriptionId("");
    setNewSetUpdateInterval("disabled");
    setNewSetDnsStrategy(recommendedDnsStrategy("proxy") ?? "remote");
    setNewSetDnsTouched(false);
    setNewSetOpen(true);
    setError(null);
    void ensureNodesLoaded();
    void ensureChainsLoaded();
    void ensureSubscriptionsLoaded();
  }

  /** Subscription picker shared by the route dialogs: the node-carrying
   *  profiles (disabled ones flagged), then the picked pool's size — in red
   *  when it is empty, since an empty pool routes through PROXY — or the
   *  stale / not-enabled note. `staleName` is the stored name snapshot shown
   *  when the picked id no longer resolves. */
  function renderSubscriptionPicker(
    value: string,
    onChange: (id: string) => void,
    staleName?: string | null,
  ) {
    const picked = value ? subscriptionById.get(value) : undefined;
    const count = countSubscriptionNodes(value);
    return (
      <div className="field rule-chain-pick">
        <span>{t("rules.pickSubscription")}</span>
        {nodeSubscriptions.length === 0 ? (
          <p className="muted" style={{ margin: 0, fontSize: 12 }}>
            {t("rules.noSubscriptions")}
          </p>
        ) : (
          <SolidSelect
            value={value}
            onChange={onChange}
            aria-label={t("rules.pickSubscription")}
            options={[
              { value: "", label: t("rules.needSubscription") },
              ...(value && !picked
                ? [
                    {
                      value,
                      label: t("rules.subscriptionStaleLabel", {
                        name: staleName?.trim() || value,
                      }),
                    },
                  ]
                : []),
              ...nodeSubscriptions.map((s) => ({
                value: s.id,
                label: s.enabled
                  ? s.name
                  : `${s.name} · ${t("rules.subscriptionDisabledTag")}`,
              })),
            ]}
          />
        )}
        {value && !picked && (
          <p className="banner error" style={{ margin: "8px 0 0" }}>
            {t("rules.subscriptionStaleHint")}
          </p>
        )}
        {picked && !picked.enabled && (
          <p className="banner guide" style={{ margin: "8px 0 0", fontSize: 12 }}>
            {t("rules.subscriptionDisabledHint")}
          </p>
        )}
        {picked && picked.enabled && (
          <p
            className="muted"
            style={{
              margin: 0,
              fontSize: 12,
              color: count === 0 ? "var(--danger, #e55)" : undefined,
            }}
          >
            {t("rules.subscriptionMatchCount", { n: count })}
          </p>
        )}
      </div>
    );
  }

  /** Optional keyword narrowing of a subscription route — the compound rule
   *  (subscription + whitelist/blacklist). Same inputs and semantics as the
   *  keyword pool, applied inside the picked subscription only. `matchCount`
   *  is `null` while there is nothing to narrow (no subscription picked or no
   *  keyword typed); the subscription picker's own count covers that case. */
  function renderSubscriptionKeywords(args: {
    include: string;
    exclude: string;
    onInclude: (value: string) => void;
    onExclude: (value: string) => void;
    overlap: string[];
    matchCount: number | null;
    sideBySide?: boolean;
  }) {
    const { include, exclude, onInclude, onExclude, overlap, matchCount, sideBySide } = args;
    const fields = [
      <label className="field" key="inc" style={sideBySide ? undefined : { marginBottom: 8 }}>
        <span>{t("rules.smartInclude")}</span>
        <input
          autoCapitalize="off"
          autoCorrect="off"
          spellCheck={false}
          value={include}
          onChange={(e) => onInclude(e.target.value)}
          placeholder={t("rules.smartIncludePh")}
        />
      </label>,
      <label className="field" key="exc">
        <span>{t("rules.smartExclude")}</span>
        <input
          autoCapitalize="off"
          autoCorrect="off"
          spellCheck={false}
          value={exclude}
          onChange={(e) => onExclude(e.target.value)}
          placeholder={t("rules.smartExcludePh")}
        />
      </label>,
    ];
    return (
      <div className="field rule-smart-filters">
        <p className="muted" style={{ margin: "0 0 8px", fontSize: 12 }}>
          {t("rules.subscriptionKeywordsHint")}
        </p>
        {sideBySide ? <div className="edit-set-smart-row">{fields}</div> : fields}
        {overlap.length > 0 ? (
          <p className="banner error" style={{ margin: 0, fontSize: 12 }}>
            {t("rules.smartKeywordConflict", { k: overlap.join("、") })}
          </p>
        ) : matchCount !== null ? (
          <p
            className="muted"
            style={{
              margin: 0,
              fontSize: 12,
              color: matchCount === 0 ? "var(--danger, #e55)" : undefined,
            }}
          >
            {t("rules.subscriptionFilteredMatchCount", { n: matchCount })}
          </p>
        ) : null}
      </div>
    );
  }

  async function onCreateSet(e: FormEvent) {
    e.preventDefault();
    const name = newSetName.trim();
    if (!name) {
      setError(t("rules.needName"));
      return;
    }
    if (newSetTarget === "node" && newSetNodeIds.length === 0) {
      setError(t("rules.needNode"));
      return;
    }
    if (newSetTarget === "chain" && !newSetChainId.trim()) {
      setError(t("rules.needChain"));
      return;
    }
    if (newSetTarget === "subscription" && !newSetSubscriptionId.trim()) {
      setError(t("rules.needSubscription"));
      return;
    }
    if (newSetKeywordOverlap.length > 0) {
      setError(
        t("rules.smartKeywordConflict", { k: newSetKeywordOverlap.join("、") }),
      );
      return;
    }
    setNewSetBusy(true);
    setError(null);
    try {
      if (newSetKind === "remote" && !/^https?:\/\//i.test(newSetUrl.trim())) {
        setError(t("rules.remoteUrlInvalid"));
        return;
      }
      const set = await createRuleSet(
        name,
        newSetKind === "remote" ? newSetUrl.trim() : null,
        // "filter" rides on the smart keyword-pool target; the backend maps
        // it to the whole-set Filter strategy.
        newSetTarget === "filter" ? "smart" : newSetTarget,
        newSetKind === "remote" ? newSetUpdateInterval : null,
        newSetTarget === "node" ? (newSetNodeIds[0] ?? null) : null,
        newSetTarget === "node" ? newSetNodeIds : null,
        newSetTarget === "filter" || newSetTarget === "subscription"
          ? parseKeywords(newSetSmartInclude)
          : null,
        newSetTarget === "filter" || newSetTarget === "subscription"
          ? parseKeywords(newSetSmartExclude)
          : null,
        newSetTarget === "chain" ? newSetChainId : null,
        newSetTarget === "block" ? null : newSetDnsStrategy,
        newSetTarget === "subscription" ? newSetSubscriptionId : null,
      );
      const list = await listRuleSets();
      setSets(list);
      setViewSetId(set.id);
      setRules([]);
      setNewSetOpen(false);
      if (newSetKind === "remote") void onRefreshRemoteSet(set.id);
    } catch (err) {
      setError(typeof err === "string" ? err : String(err));
    } finally {
      setNewSetBusy(false);
    }
  }

  async function onRefreshRemoteSet(id: string) {
    setRemoteBusyIds((current) => new Set(current).add(id));
    setError(null);
    try {
      await refreshRemoteRuleSet(id);
      await reloadSets();
    } catch (err) {
      setError(typeof err === "string" ? err : String(err));
      await reloadSets().catch(() => undefined);
    } finally {
      setRemoteBusyIds((current) => {
        const next = new Set(current);
        next.delete(id);
        return next;
      });
    }
  }

  /** Xray mode: the builtin sets are backed by geodata files — refresh
   *  re-downloads the .dat files instead of the .srs cache. */
  async function onRefreshGeodata(setId: string) {
    setRemoteBusyIds((current) => new Set(current).add(setId));
    setError(null);
    try {
      setGeodata(await refreshGeodata(true, geoCore));
    } catch (err) {
      setError(typeof err === "string" ? err : String(err));
    } finally {
      setRemoteBusyIds((current) => {
        const next = new Set(current);
        next.delete(setId);
        return next;
      });
    }
  }

  function openEditSet(target: RuleSetSummary) {
    setMenuSetId(null);
    setEditSetTarget(target);
    setEditSetName(target.name);
    setEditSetUrl(target.remote?.url ?? "");
    const interval = target.remote?.update_interval;
    setEditSetUpdateInterval(
      interval === "1h" || interval === "12h" || interval === "24h"
        ? interval
        : "disabled",
    );
    setEditSetDnsStrategy(target.dns_strategy);
    // Seed the picker with the set's *current* route — "smart" (per-rule
    // Mixed) has no settable target, so it maps to the display-only
    // "mixed" sentinel. RuleSetStrategy's "filter" is RuleTarget's "smart"
    // (same concept, different literal — see strategyLabel).
    setEditSetRouteTarget(
      target.strategy === "smart"
        ? "mixed"
        : target.strategy === "filter"
          ? "smart"
          : target.strategy,
    );
    setEditSetNodeIds(setNodeSelection(target));
    setEditSetNodeQuery("");
    setEditSetSmartInclude((target.smart_include ?? []).join(" "));
    setEditSetSmartExclude((target.smart_exclude ?? []).join(" "));
    setEditSetChainId(target.chain_id ?? "");
    setEditSetChainQuery("");
    setEditSetSubscriptionId(target.subscription_id ?? "");
    void ensureNodesLoaded();
    void ensureChainsLoaded();
    void ensurePoolsLoaded();
    void ensureSubscriptionsLoaded();
  }

  async function onEditSet(e: FormEvent) {
    e.preventDefault();
    if (!editSetTarget || !editSetName.trim() || editSetBusy) return;
    if (editSetRouteTarget === "node" && editSetNodeIds.length === 0) {
      setError(t("rules.needNode"));
      return;
    }
    if (editSetRouteTarget === "smart" && editSetKeywordOverlap.length > 0) {
      setError(
        t("rules.smartKeywordConflict", { k: editSetKeywordOverlap.join("、") }),
      );
      return;
    }
    if (editSetRouteTarget === "chain" && !editSetChainId.trim()) {
      setError(t("rules.needChain"));
      return;
    }
    if (editSetRouteTarget === "subscription" && !editSetSubscriptionId.trim()) {
      setError(t("rules.needSubscription"));
      return;
    }
    const id = editSetTarget.id;
    const remote = editSetTarget.remote;
    const nextUrl = editSetUrl.trim();
    const urlChanged = !!remote && remote.url !== nextUrl;
    const dnsChanged = editSetDnsStrategy !== editSetTarget.dns_strategy;
    // Skip the batch re-apply (and the restart it triggers) when the picked
    // route is identical to what the set already has — "leave unchanged"
    // itself, or a re-pick of the same node/keywords/chain.
    const routeUnchanged = editSetRouteUnchanged(editSetTarget);
    setEditSetBusy(true);
    setError(null);
    try {
      await updateRuleSet(
        id,
        editSetName.trim(),
        remote ? nextUrl : null,
        remote ? editSetUpdateInterval : null,
        dnsChanged ? editSetDnsStrategy : null,
      );
      // "mixed" is display-only (current per-rule Mixed strategy) and can
      // never be applied; a real pick that matches the set's current route
      // is a no-op too — only an actual change re-applies (batch-overwrites)
      // every rule's target.
      if (editSetRouteTarget !== "mixed" && !routeUnchanged) {
        await batchSetRuleTargets(
          id,
          editSetRouteTarget,
          editSetRouteTarget === "node" ? (editSetNodeIds[0] ?? null) : null,
          editSetRouteTarget === "node" ? editSetNodeIds : null,
          editSetRouteTarget === "smart" || editSetRouteTarget === "subscription"
            ? parseKeywords(editSetSmartInclude)
            : null,
          editSetRouteTarget === "smart" || editSetRouteTarget === "subscription"
            ? parseKeywords(editSetSmartExclude)
            : null,
          editSetRouteTarget === "chain" ? editSetChainId : null,
          editSetRouteTarget === "subscription" ? editSetSubscriptionId : null,
        );
      }
      await Promise.all([
        reloadSets(),
        editSetRouteTarget !== "mixed" && !routeUnchanged && viewSetId === id
          ? reloadRules(id)
          : Promise.resolve(),
      ]);
      setEditSetTarget(null);
      if (urlChanged) void onRefreshRemoteSet(id);
    } catch (err) {
      setError(typeof err === "string" ? err : String(err));
    } finally {
      setEditSetBusy(false);
    }
  }

  /** ⋮ menu quick action: switch the set's DNS resolver policy. */
  async function onQuickDns(s: RuleSetSummary, strategy: RuleSetDnsStrategy) {
    if (s.dns_strategy === strategy) return;
    try {
      await setRuleSetDnsStrategy(s.id, strategy);
      await reloadSets();
    } catch (err) {
      setError(typeof err === "string" ? err : String(err));
    }
  }

  /** ⋮ menu quick action: plain route flip, chain pick or subscription pick.
   *  Re-applies (and restarts) only when the choice differs from the current
   *  route. Re-pointing an already compound pool (subscription + keywords) to
   *  another subscription keeps its keyword narrowing; from any other route
   *  the pick is a plain subscription pool. */
  async function onQuickRoute(
    s: RuleSetSummary,
    target: "proxy" | "direct" | "block" | "chain" | "subscription",
    chainId?: string,
    subscriptionId?: string,
  ) {
    if (target === "chain") {
      if (!chainId || (s.strategy === "chain" && s.chain_id === chainId)) return;
    } else if (target === "subscription") {
      if (
        !subscriptionId ||
        (s.strategy === "subscription" && s.subscription_id === subscriptionId)
      ) {
        return;
      }
    } else if (s.strategy === target) {
      return;
    }
    try {
      const keepsKeywords = target === "subscription" && s.strategy === "subscription";
      await batchSetRuleTargets(
        s.id,
        target,
        null,
        null,
        keepsKeywords ? (s.smart_include ?? null) : null,
        keepsKeywords ? (s.smart_exclude ?? null) : null,
        target === "chain" ? chainId : null,
        target === "subscription" ? subscriptionId : null,
      );
      await reloadSets();
      if (viewSetId === s.id) await reloadRules(s.id);
    } catch (err) {
      setError(typeof err === "string" ? err : String(err));
    }
  }

  async function onDeleteSet(target: RuleSetSummary | null | undefined = viewSet) {
    if (!target || busy) return;
    if (!confirm(t("rules.deleteSetConfirm", { name: target.name }))) return;
    setBusy(true);
    setError(null);
    try {
      await deleteRuleSet(target.id);
      if (viewSetId === target.id) setViewSetId(null);
      await reload();
    } catch (err) {
      setError(typeof err === "string" ? err : String(err));
    } finally {
      setBusy(false);
    }
  }

  function isFactorySet(s: RuleSetSummary | undefined | null) {
    if (!s) return false;
    // Only the bundled remote rule sets are resettable; legacy `builtin-*`
    // list sets are recognized but no longer restorable.
    return s.resettable;
  }

  async function onResetFactory(target: RuleSetSummary | null | undefined = viewSet) {
    if (!target || !isFactorySet(target)) return;
    const name = target.name;
    if (
      !confirm(
        t("rules.resetSingleConfirm", { name }),
      )
    ) {
      return;
    }
    try {
      await resetRuleSet(target.id);
      if (viewSetId === target.id) await reloadRules(target.id);
      await reloadSets();
    } catch (err) {
      setError(typeof err === "string" ? err : String(err));
    }
  }

  async function onToggle(rule: Rule) {
    if (!viewSetId) return;
    try {
      await setRuleEnabled(rule.id, !rule.enabled, viewSetId);
      await reloadRules(viewSetId);
    } catch (err) {
      setError(typeof err === "string" ? err : String(err));
    }
  }

  async function onDelete(id: string) {
    if (!viewSetId || !confirm(t("rules.deleteRuleConfirm"))) return;
    try {
      await removeRule(id, viewSetId);
      await reloadRules(viewSetId);
      await reloadSets();
    } catch (err) {
      setError(typeof err === "string" ? err : String(err));
    }
  }

  async function persistOrder(items: RuleSetSummary[], startIds: string[]) {
    const orderedIds = items.map((s) => s.id);
    if (orderedIds.join("\0") === startIds.join("\0")) return;
    if (persistLockRef.current) return;
    persistLockRef.current = true;
    setError(null);
    try {
      const list = await reorderRuleSets(orderedIds);
      setSets(list);
    } catch (err) {
      setError(typeof err === "string" ? err : String(err));
      await reloadSets();
    } finally {
      persistLockRef.current = false;
    }
  }

  /**
   * Pointer-based card sorting (HTML5 DnD is unreliable in Tauri WebView):
   * lift a fixed clone out of the list, open a highlighted insertion gap,
   * then persist the committed order.
   */
  const { drag, onItemPointerDown } = useRulesetDragSort<RuleSetSummary>({
    items: sets,
    onReorder: (next, startIds) => {
      setSets(next);
      void persistOrder(next, startIds);
    },
  });

  async function moveSet(id: string, dir: -1 | 1) {
    const list = setsRef.current;
    const idx = list.findIndex((s) => s.id === id);
    const to = idx + dir;
    if (idx < 0 || to < 0 || to >= list.length) return;
    const next = [...list];
    const [moved] = next.splice(idx, 1);
    next.splice(to, 0, moved);
    setSets(next);
    await persistOrder(
      next,
      list.map((s) => s.id),
    );
  }

  // Sidebar cards. During a drag the source card leaves the list (a fixed
  // clone follows the pointer) and a highlighted gap opens at the live
  // insertion slot; numbering follows rendered slots so the pending order is
  // visible while dragging. Iterating the gap over the *others* sequence (the
  // source excluded) keeps exactly one gap per render — keying it over the
  // raw list duplicated the gap whenever insertIndex === fromIndex and left
  // orphaned gap nodes behind after the drag.
  const setCards: ReactNode[] = [];
  {
    const others = drag ? sets.filter((s) => s.id !== drag.id) : sets;
    for (let index = 0; index < others.length; index++) {
      const s = others[index];
      if (drag && setCards.length === drag.insertIndex) {
        setCards.push(
          <div
            key="ruleset-drop-gap"
            className="ruleset-drop-gap"
            style={{ height: drag.height }}
            aria-hidden="true"
          />,
        );
      }
      // User-added .srs sets are skipped by the Xray generator (builtin
      // remote sets map to geosite/geoip and keep working).
      const srsInert = !!(geoCore && s.remote && !s.builtin);
      setCards.push(
        <div
          key={s.id}
          data-ruleset-id={s.id}
          className={[
            "ruleset-item",
            viewSetId === s.id ? "selected" : "",
            srsInert ? "xray-inert" : "",
          ]
            .filter(Boolean)
            .join(" ")}
          style={srsInert ? { opacity: 0.55 } : undefined}
          title={srsInert ? t("rules.remoteSrsInert") : undefined}
          onPointerDown={(e) => onItemPointerDown(s.id, e)}
          onClick={() => setViewSetId(s.id)}
          role="listitem"
          tabIndex={0}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") {
              setViewSetId(s.id);
            }
            if (e.key === "ArrowUp") {
              e.preventDefault();
              void moveSet(s.id, -1);
            }
            if (e.key === "ArrowDown") {
              e.preventDefault();
              void moveSet(s.id, 1);
            }
          }}
        >
          <div className="ruleset-item-top">
            <span
              className="ruleset-drag"
              title={t("rules.dragPrio")}
              aria-hidden="true"
            >
              ⋮⋮
            </span>
            <span className="ruleset-prio muted">{setCards.length + 1}</span>
            <span className="ruleset-name">{s.name}</span>
            {s.remote &&
              (remoteBusyIds.has(s.id) ||
                s.remote.download_status === "downloading") && (
                <span
                  className="lat-spinner ruleset-download-spinner"
                  title={t("rules.downloadingTooltip")}
                  aria-label={t("rules.downloadingTooltip")}
                />
              )}
            {togglingIds.has(s.id) && (
              <span
                className="lat-spinner ruleset-toggle-spinner"
                title={t("rules.applyingTooltip")}
                aria-label={t("rules.applyingTooltip")}
              />
            )}
            <GlassSwitchControl
              checked={s.enabled}
              size="sm"
              disabled={
                (!s.enabled && s.rule_count === 0) || srsInert
              }
              title={
                srsInert
                  ? t("rules.remoteSrsInert")
                  : !s.enabled && s.rule_count === 0
                    ? t("rules.enableEmptyHint")
                    : s.enabled
                      ? t("rules.disableSet")
                      : t("rules.enableSet")
              }
              onClick={(e) => {
                e.stopPropagation();
              }}
              onChange={(checked) => void onToggleSet(s.id, checked)}
            />
            <div className="rule-menu" data-ruleset-menu>
              <button
                type="button"
                className="rule-menu-trigger"
                aria-label={t("rules.setMenuAria", { name: s.name })}
                aria-haspopup="menu"
                aria-expanded={menuSetId === s.id}
                onClick={(e) => {
                  e.stopPropagation();
                  setMenuRuleId(null);
                  setMenuSetId((id) => (id === s.id ? null : s.id));
                  // Chain flyout in the route submenu needs the chain list.
                  void ensureChainsLoaded();
                  // Subscription flyout likewise.
                  void ensureSubscriptionsLoaded();
                }}
              >
                ⋮
              </button>
              {menuSetId === s.id && (
                <div
                  className={`rule-menu-pop ruleset-menu-pop${
                    index < Math.ceil(sets.length / 2) ? " open-down" : ""
                  }`}
                  role="menu"
                >
                  {s.strategy !== "block" && (
                    <div className="rule-menu-subhost" role="none">
                      <button
                        type="button"
                        role="menuitem"
                        aria-haspopup="menu"
                        className="rule-menu-item rule-menu-sub-trigger"
                      >
                        {t("rules.setMenuDnsTitle")}
                        <span className="rule-menu-caret" aria-hidden>›</span>
                      </button>
                      <div className="rule-menu-sub" role="menu">
                        {(["local", "domestic", "remote"] as RuleSetDnsStrategy[]).map((v) => (
                          <button
                            key={v}
                            type="button"
                            role="menuitem"
                            className="rule-menu-item"
                            onClick={(e) => {
                              e.stopPropagation();
                              setMenuSetId(null);
                              void onQuickDns(s, v);
                            }}
                          >
                            <span className={`menu-dot${s.dns_strategy === v ? " on" : ""}`} aria-hidden />
                            {dnsStrategyLabel(v)}
                          </button>
                        ))}
                      </div>
                    </div>
                  )}
                  <div className="rule-menu-subhost" role="none">
                    <button
                      type="button"
                      role="menuitem"
                      aria-haspopup="menu"
                      className="rule-menu-item rule-menu-sub-trigger"
                    >
                      {t("rules.menuRouteLabel")}
                      <span className="rule-menu-caret" aria-hidden>›</span>
                    </button>
                    <div className="rule-menu-sub" role="menu">
                      {(["proxy", "direct", "block"] as const).map((target) => (
                        <button
                          key={target}
                          type="button"
                          role="menuitem"
                          className="rule-menu-item"
                          onClick={(e) => {
                            e.stopPropagation();
                            setMenuSetId(null);
                            void onQuickRoute(s, target);
                          }}
                        >
                          <span className={`menu-dot${s.strategy === target ? " on" : ""}`} aria-hidden />
                          {strategyLabel(target)}
                        </button>
                      ))}
                      <div className="rule-menu-subhost" role="none">
                        <button
                          type="button"
                          role="menuitem"
                          aria-haspopup="menu"
                          className="rule-menu-item rule-menu-sub-trigger"
                        >
                          <span className={`menu-dot${s.strategy === "chain" ? " on" : ""}`} aria-hidden />
                          {t("rules.targetChainShort")}
                          <span className="rule-menu-caret" aria-hidden>›</span>
                        </button>
                        <div className="rule-menu-sub" role="menu">
                          {chains.length === 0 ? (
                            <span className="rule-menu-empty">{t("rules.noChains")}</span>
                          ) : (
                            chains.map((c) => (
                              <button
                                key={c.id}
                                type="button"
                                role="menuitem"
                                className="rule-menu-item"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  setMenuSetId(null);
                                  void onQuickRoute(s, "chain", c.id);
                                }}
                              >
                                <span
                                  className={`menu-dot${s.strategy === "chain" && s.chain_id === c.id ? " on" : ""}`}
                                  aria-hidden
                                />
                                {c.name}
                              </button>
                            ))
                          )}
                        </div>
                      </div>
                      <div className="rule-menu-subhost" role="none">
                        <button
                          type="button"
                          role="menuitem"
                          aria-haspopup="menu"
                          className="rule-menu-item rule-menu-sub-trigger"
                        >
                          <span className={`menu-dot${s.strategy === "subscription" ? " on" : ""}`} aria-hidden />
                          {t("rules.targetSubscriptionShort")}
                          <span className="rule-menu-caret" aria-hidden>›</span>
                        </button>
                        <div className="rule-menu-sub" role="menu">
                          {nodeSubscriptions.length === 0 ? (
                            <span className="rule-menu-empty">{t("rules.noSubscriptions")}</span>
                          ) : (
                            nodeSubscriptions.map((sub) => (
                              <button
                                key={sub.id}
                                type="button"
                                role="menuitem"
                                className="rule-menu-item"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  setMenuSetId(null);
                                  void onQuickRoute(s, "subscription", undefined, sub.id);
                                }}
                              >
                                <span
                                  className={`menu-dot${s.strategy === "subscription" && s.subscription_id === sub.id ? " on" : ""}`}
                                  aria-hidden
                                />
                                {sub.name}
                                {!sub.enabled ? ` · ${t("rules.subscriptionDisabledTag")}` : ""}
                              </button>
                            ))
                          )}
                        </div>
                      </div>
                      <button
                        type="button"
                        role="menuitem"
                        className="rule-menu-item"
                        onClick={(e) => {
                          e.stopPropagation();
                          setMenuSetId(null);
                          openEditSet(s);
                        }}
                      >
                        {t("rules.menuMore")}
                      </button>
                    </div>
                  </div>
                  <button
                    type="button"
                    role="menuitem"
                    className="rule-menu-item"
                    onClick={(e) => {
                      e.stopPropagation();
                      openEditSet(s);
                    }}
                  >
                    {t("rules.editSet")}
                  </button>
                  {isFactorySet(s) && (
                    <button
                      type="button"
                      role="menuitem"
                      className="rule-menu-item"
                      onClick={(e) => {
                        e.stopPropagation();
                        setMenuSetId(null);
                        void onResetFactory(s);
                      }}
                    >
                      {t("rules.resetFactory")}
                    </button>
                  )}
                  {s.remote && (
                    <button
                      type="button"
                      role="menuitem"
                      className="rule-menu-item"
                      disabled={remoteBusyIds.has(s.id)}
                      onClick={(e) => {
                        e.stopPropagation();
                        setMenuSetId(null);
                        // Builtin sets under Xray refresh the geodata files.
                        if (geoCore && s.builtin && XRAY_GEODATA_SETS[s.id]) {
                          void onRefreshGeodata(s.id);
                        } else {
                          void onRefreshRemoteSet(s.id);
                        }
                      }}
                    >
                      {t("common.update")}
                    </button>
                  )}
                  <button
                    type="button"
                    role="menuitem"
                    className="rule-menu-item danger"
                    disabled={
                      !!s.remote &&
                      (remoteBusyIds.has(s.id) ||
                        s.remote.download_status === "downloading")
                    }
                    onClick={(e) => {
                      e.stopPropagation();
                      setMenuSetId(null);
                      void onDeleteSet(s);
                    }}
                  >
                    {t("common.delete")}
                  </button>
                </div>
              )}
            </div>
          </div>
          <div className="muted" style={{ fontSize: 12 }}>
            <span className={`ruleset-strategy-label strategy-${s.strategy}`}>
              {strategyLabel(s.strategy)}
            </span>
            {(s.node_ids?.length ?? 0) >= 2 && (
              <span className="ruleset-builtin-label">
                {t("rules.nodePoolCount", { n: s.node_ids!.length })}
              </span>
            )}
            {s.strategy === "subscription" && (
              <span
                className="ruleset-builtin-label ruleset-subscription-label"
                title={[
                  s.subscription_name?.trim() || t("rules.subscriptionMissing"),
                  keywordSummary(s.smart_include, s.smart_exclude),
                ]
                  .filter(Boolean)
                  .join(" · ")}
              >
                {s.subscription_name?.trim() || t("rules.subscriptionMissing")}
                {/* Compound pool (subscription + keywords): the narrowing in
                    the same `+a -b` shorthand the per-rule pills use. */}
                {keywordSummary(s.smart_include, s.smart_exclude) && (
                  <span className="ruleset-subscription-keywords">
                    {" "}
                    {keywordSummary(s.smart_include, s.smart_exclude)}
                  </span>
                )}
              </span>
            )}
            {s.builtin && (
              <span className="ruleset-builtin-label">{t("rules.builtin")}</span>
            )}
            {" · "}
            {t("rules.rulesCount", { n: s.rule_count })}
          </div>
        </div>,
      );
    }
    if (drag && setCards.length === drag.insertIndex) {
      setCards.push(
        <div
          key="ruleset-drop-gap-end"
          className="ruleset-drop-gap"
          style={{ height: drag.height }}
          aria-hidden="true"
        />,
      );
    }
  }

  const body = (
    <>
      {!embedded && (
        <div className="rules-toolbar page-header">
          <div>
            <h1>{t("rules.title")}</h1>
            <p className="page-desc">{t("rules.desc")}</p>
          </div>
        </div>
      )}

      {error && (
        <ErrorModal message={error} onClose={() => setError(null)} />
      )}

      <div className="rules-layout">
        <aside className="card ruleset-list rules-route-list">
          <div className="ruleset-list-actions">
            <GlassButton
              icon="+"
              onClick={openNewSet}
              title={t("rules.newSetTitle")}
            >
              {t("rules.newSet")}
            </GlassButton>
            <GlassButton
              icon="↺"
              onClick={() => void onResetAllBuiltin()}
              disabled={busy}
              title={t("rules.resetAllBuiltinHint")}
            >
              {t("rules.resetAllBuiltin")}
            </GlassButton>
          </div>
          <div className="ruleset-final" title={t("rules.finalHint")}>
            <span className="muted ruleset-final-label">{t("rules.final")}</span>
            <GlassSeg
              value={routeFinal}
              ariaLabel={t("rules.final")}
              disabled={finalBusy}
              onChange={(v) => void onRouteFinalChange(v as RouteFinal)}
              options={[
                { value: "proxy", label: t("rules.finalProxy") },
                { value: "direct", label: t("rules.finalDirect") },
                { value: "block", label: t("rules.finalBlock") },
              ]}
            />
          </div>
          <div className="ruleset-list-title">
            {t("rules.sets")}
            <span className="ruleset-list-hint">{t("rules.dragHint")}</span>
          </div>
          {setCards}
        </aside>

        <section className="rules-main">
          <div className="rules-toolbar card">
            <div className="header-actions rules-main-actions">
              <div className="rules-policy-control">
                <span className="muted rules-policy-label">{t("rules.routeLabel")}</span>
                <span
                  className={`pill target-${viewSet?.strategy ?? "proxy"} rules-strategy-pill`}
                  title={t("rules.strategyEditHint")}
                  aria-label={t("rules.routeStrategyAria")}
                >
                  {strategyLabel(viewSet?.strategy ?? "proxy")}
                  {(viewSet?.node_ids?.length ?? 0) >= 2 &&
                    ` · ${t("rules.nodePoolCount", { n: viewSet!.node_ids!.length })}`}
                  {viewSet?.strategy === "subscription" &&
                    ` · ${viewSet.subscription_name?.trim() || t("rules.subscriptionMissing")}`}
                  {viewSet?.strategy === "subscription" &&
                    keywordSummary(viewSet.smart_include, viewSet.smart_exclude) &&
                    ` · ${keywordSummary(viewSet.smart_include, viewSet.smart_exclude)}`}
                </span>
              </div>
              <div className="rules-toolbar-tail">
                <input
                  autoCapitalize="off"
                  autoCorrect="off"
                  spellCheck={false}
                  className="search rules-filter"
                  placeholder={t("rules.filter")}
                  value={filter}
                  onChange={(e) => {
                    setFilter(e.target.value);
                    setRemotePageIndex(0);
                  }}
                />
                <GlassButton
                  icon="+"
                  onClick={openCreate}
                  disabled={!viewSetId || !!viewSet?.remote}
                  title={t("rules.addRuleTitle")}
                >
                  {t("common.add")}
                </GlassButton>
              </div>
            </div>
          </div>

          {loading ? (
            <div className="empty">{t("common.loading")}</div>
          ) : geoCore &&
              viewSet?.remote &&
              viewSet.builtin &&
              XRAY_GEODATA_SETS[viewSet.id] ? (
            (() => {
              const geo = XRAY_GEODATA_SETS[viewSet.id];
              const file =
                geo.dat === "geoip" ? geodata?.geoip : geodata?.geosite;
              const busy = remoteBusyIds.has(viewSet.id);
              return (
                <div className="card remote-rule-status">
                  <div className="muted">
                    {t("rules.xrayGeoHint", { matcher: geo.matcher })}
                  </div>
                  <div className="muted" style={{ marginTop: "0.3rem" }}>
                    {geoCore === "mihomo"
                      ? t("rules.mihomoGeoSource")
                      : t("rules.xrayGeoSource")}
                  </div>
                  <div className="remote-cache-row" style={{ marginTop: "0.45rem" }}>
                    <span className="muted">{t("rules.cacheFile")}</span>
                    <code className="remote-cache-path">
                      {geoCore === "mihomo"
                        ? geo.dat === "geoip"
                          ? "Country.mmdb"
                          : "GeoSite.dat"
                        : `${geo.dat}.dat`}
                      {file?.present
                        ? ` · ${fmtDatSize(file.bytes)} · ${fmtDatTime(file.modified_at)}`
                        : ""}
                    </code>
                    <GlassButton
                      onClick={() => void onRefreshGeodata(viewSet.id)}
                      disabled={busy}
                    >
                      {busy ? t("rules.xrayGeoUpdating") : t("rules.xrayGeoUpdate")}
                    </GlassButton>
                  </div>
                  {file && !file.present && (
                    <div className="muted" style={{ marginTop: "0.35rem" }}>
                      {t("rules.xrayGeoMissing")}
                    </div>
                  )}
                </div>
              );
            })()
          ) : viewSet?.remote ? (
            <>
              <div className="card remote-rule-status">
                <div className="muted">
                  {viewSet.remote.download_status === "downloading"
                    ? t("rules.remoteDownloadingHint")
                    : viewSet.remote.download_status === "error"
                      ? t("rules.remoteDownloadFailed", {
                          error: viewSet.remote.download_error ?? t("rules.unknownError"),
                        })
                      : viewSet.remote.local_path
                        ? remoteParsed
                          ? t("rules.remoteParsedHint", { n: viewSet.rule_count })
                          : t("rules.remoteCachedHint", {
                              n: viewSet.rule_count ?? viewSet.remote.rule_count ?? 0,
                            })
                        : t("rules.remoteWaitingHint")}
                </div>
                {viewSet.remote.local_path && (
                  <div className="remote-cache-row">
                    <span className="muted">{t("rules.cacheFile")}</span>
                    <code className="remote-cache-path" title={viewSet.remote.local_path}>
                      {viewSet.remote.local_path}
                    </code>
                    {!remoteParsed && (
                      <GlassButton
                        onClick={() => setRemoteParsed(true)}
                        disabled={remoteRulesLoading}
                      >
                        {remoteRulesLoading
                          ? t("rules.parsingRules")
                          : t("rules.parseAndShow")}
                      </GlassButton>
                    )}
                  </div>
                )}
              </div>
              {remoteRulesLoading && !remotePage ? (
                <div className="empty muted">{t("rules.parsingRules")}</div>
              ) : remoteRulesError ? (
                <div className="empty card error">{t("rules.parseFailed", { error: remoteRulesError })}</div>
              ) : remotePage && remotePage.items.length > 0 ? (
                <div className="card table-wrap remote-rules-wrap">
                  <table className="remote-rules-table">
                    <colgroup>
                      <col className="col-index" />
                      <col className="col-kind" />
                      <col />
                    </colgroup>
                    <thead>
                      <tr>
                        <th>#</th>
                        <th>{t("rules.type")}</th>
                        <th>{t("rules.matchCondition")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {remotePage.items.map((item) => (
                        <tr key={item.index}>
                          <td className="rule-ord">{item.index}</td>
                          <td className="rule-type"><code>{ruleTypeLabel(item.kind)}</code></td>
                          <td>
                            {item.complex ? (
                              <details className="remote-rule-details">
                                <summary title={item.summary}>
                                  {item.summary || t("rules.viewRawRule")}
                                </summary>
                                <pre>{item.raw}</pre>
                                {item.raw_truncated && (
                                  <div className="muted remote-rule-truncated">
                                    {t("rules.truncatedHint")}
                                  </div>
                                )}
                              </details>
                            ) : (
                              <div className="remote-rule-summary" title={item.summary}>
                                {item.summary}
                              </div>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  <div className="remote-rule-pagination">
                    <span className="muted">
                      {remotePage.offset + 1}–{remotePage.offset + remotePage.items.length} / {remotePage.total}
                    </span>
                    <GlassButton
                      onClick={() => setRemotePageIndex((page) => Math.max(0, page - 1))}
                      disabled={remotePageIndex === 0 || remoteRulesLoading}
                    >
                      {t("rules.prevPage")}
                    </GlassButton>
                    <GlassButton
                      onClick={() => setRemotePageIndex((page) => page + 1)}
                      disabled={remotePage.offset + remotePage.items.length >= remotePage.total || remoteRulesLoading}
                    >
                      {t("rules.nextPage")}
                    </GlassButton>
                  </div>
                </div>
              ) : remoteParsed && viewSet.remote.local_path ? (
                <div className="empty card muted">
                  {filter.trim() ? t("rules.noMatchRemote") : t("rules.emptyRemote")}
                </div>
              ) : null}
            </>
          ) : filtered.length === 0 ? (
            <div className="empty card muted">{t("rules.empty")}</div>
          ) : (
            <div className="card table-wrap rules-table-wrap">
              <table className="rules-table">
                <colgroup>
                  <col className="col-ord" />
                  <col className="col-type" />
                  <col className="col-payload" />
                  <col className="col-target" />
                  <col className="col-enabled" />
                  <col className="col-actions" />
                </colgroup>
                <thead>
                  <tr>
                    <th>{t("rules.ord")}</th>
                    <th>{t("rules.type")}</th>
                    <th>{t("rules.payload")}</th>
                    <th>{t("rules.target")}</th>
                    <th>{t("rules.enable")}</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((r) => (
                    <tr
                      key={r.id}
                      className={r.enabled ? "rule-row" : "rule-row row-disabled"}
                      onClick={() => openEdit(r)}
                    >
                      <td className="rule-ord">{r.ord}</td>
                      <td className="rule-type">
                        <code>{ruleTypeLabel(r.type)}</code>
                      </td>
                      <td className="rule-payload" title={r.payload}>
                        {r.payload}
                      </td>
                      <td className="rule-target">
                        {(() => {
                          const lab = targetLabel({
                            ...r,
                            target: clampTargetForSet(r.target),
                          });
                          return (
                            <span
                              className={`pill ${lab.cls}`}
                              title={
                                lab.stale
                                  ? r.target === "subscription"
                                    ? t("rules.subscriptionStaleHint")
                                    : t("rules.nodeStaleHint")
                                  : r.target === "node"
                                    ? r.node_id ?? lab.text
                                    : lab.text
                              }
                            >
                              {lab.text}
                            </span>
                          );
                        })()}
                      </td>
                      <td
                        className="rule-enabled-cell"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <GlassSwitchControl
                          checked={r.enabled}
                          size="sm"
                          title={r.enabled ? t("rules.disableRule") : t("rules.enableRule")}
                          onChange={() => void onToggle(r)}
                        />
                      </td>
                      <td
                        className="rule-actions-cell"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <div className="rule-menu" data-rule-menu>
                          <button
                            type="button"
                            className="rule-menu-trigger"
                            aria-label={t("rules.menuAria")}
                            aria-haspopup="menu"
                            aria-expanded={menuRuleId === r.id}
                            onClick={(e) => {
                              e.stopPropagation();
                              if (menuRuleId === r.id) {
                                setMenuRuleId(null);
                                return;
                              }
                              setMenuRowDown(rowMenuOpensDown(e.currentTarget));
                              setMenuRuleId(r.id);
                            }}
                          >
                            ⋮
                          </button>
                          {menuRuleId === r.id && (
                            <div
                              className={`rule-menu-pop${
                                menuRowDown ? " open-down" : ""
                              }`}
                              role="menu"
                            >
                              <button
                                type="button"
                                role="menuitem"
                                className="rule-menu-item"
                                onClick={() => {
                                  setMenuRuleId(null);
                                  openEdit(r);
                                }}
                              >
                                {t("common.edit")}
                              </button>
                              <button
                                type="button"
                                role="menuitem"
                                className="rule-menu-item danger"
                                onClick={() => {
                                  setMenuRuleId(null);
                                  void onDelete(r.id);
                                }}
                              >
                                {t("common.delete")}
                              </button>
                            </div>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>

      {editOpen && (
        <div className="modal-backdrop">
          <div className="modal rules-form-modal">
            <header className="modal-header">
              <h2>{editRule ? t("rules.editRule") : t("rules.addRuleTitle")}</h2>
              <button type="button" className="icon-btn" onClick={() => setEditOpen(false)}>
                ×
              </button>
            </header>
            {/* Enter inserts a newline in the textarea; saving is click-only
                (see doSave) so batch typing can never submit mid-entry. */}
            <form className="modal-body" onSubmit={(e) => e.preventDefault()}>
              <div className="field">
                <span>{t("rules.type")}</span>
                <SolidSelect
                  value={ruleType}
                  options={typeOpts}
                  onChange={(v) => setRuleType(v as RuleType)}
                  aria-label={t("rules.type")}
                />
              </div>
              <label className="field">
                <span>{t("rules.matchContent")}</span>
                <textarea
                  className="payload-textarea"
                  autoCapitalize="off"
                  autoCorrect="off"
                  spellCheck={false}
                  value={payload}
                  onChange={(e) => setPayload(e.target.value)}
                  placeholder={t("rules.payloadPlaceholder")}
                  rows={3}
                  autoFocus
                />
                {payloadSuggestion && (
                  <GlassButton
                    variant="primary"
                    className="payload-suggestion-btn"
                    title={t("rules.clickToReplace")}
                    onClick={() =>
                      setPayload(
                        payloadEntries
                          .map((entry, i) =>
                            i === payloadSuggestion.index ? payloadSuggestion.value : entry,
                          )
                          .join("\n"),
                      )
                    }
                  >
                    {t("rules.urlDetectedHint")}{" "}
                    <span className="mono">{payloadSuggestion.value}</span>
                  </GlassButton>
                )}
                {payloadIssues.length > 0 ? (
                  <div className="payload-issues" role="alert">
                    {payloadIssues.slice(0, 3).map((issue) => (
                      <div key={issue.index} className="mono">
                        {issue.kind === "domain"
                          ? t("rules.payloadInvalidDomain", { i: issue.index + 1, v: issue.value })
                          : issue.kind === "ip"
                            ? t("rules.payloadInvalidIp", { i: issue.index + 1, v: issue.value })
                            : t("rules.payloadInvalidProcess", { i: issue.index + 1, v: issue.value })}
                      </div>
                    ))}
                    {payloadIssues.length > 3 &&
                      t("rules.payloadMoreIssues", { n: payloadIssues.length - 3 })}
                  </div>
                ) : payloadEditMulti ? (
                  <div className="payload-issues" role="alert">
                    {t("rules.payloadEditSingle")}
                  </div>
                ) : payloadEntries.length > 1 ? (
                  <div className="payload-count">
                    {t("rules.payloadBatchCount", { n: payloadEntries.length })}
                  </div>
                ) : null}
              </label>
              <div className="field">
                <span>{t("rules.outbound")}</span>
                <SolidSelect
                  value={clampTargetForSet(target)}
                  options={editorTargetOpts}
                  onChange={(v) => setTarget(v as RuleTarget)}
                  aria-label={t("rules.outbound")}
                />
              </div>
              {plainDiverged && (
                <div className="banner guide rule-diverge-banner">
                  <span>{t("rules.plainDivergeBanner")}</span>
                  <GlassButton
                    onClick={() => void onConvertToSmart()}
                    disabled={busy}
                  >
                    {t("rules.convertToSmartCta")}
                  </GlassButton>
                </div>
              )}
              {viewSet?.strategy === "smart" && target === "node" && (
                <div className="field rule-node-pick">
                  <span>{t("rules.pickNode")}</span>
                  {nodes.length === 0 ? (
                    <p className="muted" style={{ margin: 0, fontSize: 12 }}>
                      {t("rules.noNodes")}
                    </p>
                  ) : (
                    <>
                      <input
                        autoCapitalize="off"
                        autoCorrect="off"
                        spellCheck={false}
                        className="search"
                        value={nodeQuery}
                        onChange={(e) => setNodeQuery(e.target.value)}
                        placeholder={t("rules.pickNodePh")}
                      />
                      <SolidSelect
                        list
                        listSize={Math.min(8, Math.max(4, filteredNodes.length || 4))}
                        value={pinNodeId}
                        onChange={setPinNodeId}
                        aria-label={t("rules.pickNode")}
                        options={[
                          { value: "", label: t("rules.needNode") },
                          ...(pinNodeId && !nodeById.has(pinNodeId)
                            ? [
                                {
                                  value: pinNodeId,
                                  label: t("rules.nodeStaleLabel", {
                                    name: editRule?.node_name ?? pinNodeId,
                                  }),
                                },
                              ]
                            : []),
                          ...filteredNodes.map((n) => ({
                            value: n.id,
                            label: n.name,
                          })),
                        ]}
                      />
                      {pinNodeId && !nodeById.has(pinNodeId) && (
                        <p className="banner error" style={{ margin: "8px 0 0" }}>
                          {t("rules.nodeStaleHint")}
                        </p>
                      )}
                    </>
                  )}
                </div>
              )}
              {viewSet?.strategy === "smart" && target === "smart" && (
                <div className="field rule-smart-filters">
                  <p className="muted" style={{ margin: "0 0 8px", fontSize: 12 }}>
                    {t("rules.smartHint")}
                  </p>
                  <label className="field" style={{ marginBottom: 8 }}>
                    <span>{t("rules.smartInclude")}</span>
                    <input
                      autoCapitalize="off"
                      autoCorrect="off"
                      spellCheck={false}
                      value={smartInclude}
                      onChange={(e) => setSmartInclude(e.target.value)}
                      placeholder={t("rules.smartIncludePh")}
                    />
                  </label>
                  <label className="field" style={{ marginBottom: 8 }}>
                    <span>{t("rules.smartExclude")}</span>
                    <input
                      autoCapitalize="off"
                      autoCorrect="off"
                      spellCheck={false}
                      value={smartExclude}
                      onChange={(e) => setSmartExclude(e.target.value)}
                      placeholder={t("rules.smartExcludePh")}
                    />
                  </label>
                  {smartKeywordOverlap.length > 0 ? (
                    <p
                      className="banner error"
                      style={{ margin: "0 0 6px", fontSize: 12 }}
                    >
                      {t("rules.smartKeywordConflict", {
                        k: smartKeywordOverlap.join("、"),
                      })}
                    </p>
                  ) : (
                    <p
                      className="muted"
                      style={{
                        margin: 0,
                        fontSize: 12,
                        color:
                          smartMatchCount === 0
                            ? "var(--danger, #e55)"
                            : undefined,
                      }}
                    >
                      {t("rules.smartMatchCount", { n: smartMatchCount })}
                    </p>
                  )}
                </div>
              )}
              {viewSet?.strategy === "smart" && target === "chain" && (
                <div className="field rule-chain-pick">
                  <span>{t("rules.pickChain")}</span>
                  {chains.length === 0 ? (
                    <p className="muted" style={{ margin: 0, fontSize: 12 }}>
                      {t("rules.noChains")}
                    </p>
                  ) : (
                    <SolidSelect
                      value={chainId}
                      onChange={setChainId}
                      aria-label={t("rules.pickChain")}
                      options={[
                        { value: "", label: t("rules.needChain") },
                        ...(chainId && !chainById.has(chainId)
                          ? [
                              {
                                value: chainId,
                                label: t("rules.chainStaleLabel", {
                                  name: editRule?.chain_name ?? chainId,
                                }),
                              },
                            ]
                          : []),
                        ...chains.map((c) => ({
                          value: c.id,
                          label: c.name,
                        })),
                      ]}
                    />
                  )}
                  {chainId && !chainById.has(chainId) && (
                    <p className="banner error" style={{ margin: "8px 0 0" }}>
                      {t("rules.chainStaleHint")}
                    </p>
                  )}
                </div>
              )}
              {viewSet?.strategy === "smart" && target === "subscription" && (
                <>
                  {renderSubscriptionPicker(
                    subscriptionId,
                    setSubscriptionId,
                    editRule?.subscription_name,
                  )}
                  {/* Compound rule: once a subscription is picked, the
                      keywords narrow inside it. */}
                  {subscriptionId.trim() &&
                    renderSubscriptionKeywords({
                      include: smartInclude,
                      exclude: smartExclude,
                      onInclude: setSmartInclude,
                      onExclude: setSmartExclude,
                      overlap: smartKeywordOverlap,
                      matchCount: smartSubscriptionMatchCount,
                    })}
                </>
              )}
              {viewSet?.strategy === "subscription" && target === "subscription" && (
                <p className="muted" style={{ margin: "0 0 8px", fontSize: 12 }}>
                  {t("rules.editorSubscriptionInheritHint", {
                    name:
                      viewSet.subscription_name?.trim() || t("rules.subscriptionMissing"),
                  })}
                  {keywordSummary(viewSet.smart_include, viewSet.smart_exclude) &&
                    ` · ${keywordSummary(viewSet.smart_include, viewSet.smart_exclude)}`}
                </p>
              )}
              {viewSet?.strategy === "filter" && target === "smart" && (
                <p className="muted" style={{ margin: "0 0 8px", fontSize: 12 }}>
                  {t("rules.editorFilterInheritHint", {
                    k: [
                      ...(viewSet.smart_include ?? []),
                      ...(viewSet.smart_exclude ?? []).map((x) => `-${x}`),
                    ].join(" ") || t("rules.filterAllNodes"),
                  })}
                </p>
              )}
              <label className="sys-proxy-row" style={{ border: "none", paddingTop: 0, marginTop: 0 }}>
                <span>{t("rules.enabled")}</span>
                <GlassSwitchControl
                  checked={enabled}
                  title={t("rules.enabled")}
                  onChange={setEnabled}
                />
              </label>
              <footer className="modal-footer">
                <GlassButton onClick={() => setEditOpen(false)}>
                  {t("common.cancel")}
                </GlassButton>
                <GlassButton
                  type="button"
                  variant="primary"
                  disabled={
                    busy ||
                    plainDiverged ||
                    !payload.trim() ||
                    payloadIssues.length > 0 ||
                    payloadEditMulti ||
                    (viewSet?.strategy === "smart" && target === "node" && !pinNodeId.trim()) ||
                    (viewSet?.strategy === "smart" && target === "smart" &&
                      (nodes.length === 0 || smartKeywordOverlap.length > 0)) ||
                    (viewSet?.strategy === "smart" && target === "subscription" &&
                      (!subscriptionId.trim() || smartKeywordOverlap.length > 0))
                  }
                  onClick={() => void doSave()}
                >
                  {busy
                    ? t("common.saving")
                    : !editRule && payloadEntries.length > 1
                      ? t("rules.payloadSaveCount", { n: payloadEntries.length })
                      : t("common.save")}
                </GlassButton>
              </footer>
            </form>
          </div>
        </div>
      )}

      {newSetOpen && (
        <div
          className="modal-backdrop"
        >
          <div className="modal rules-form-modal">
            <header className="modal-header">
              <h2>{t("rules.newSetTitle")}</h2>
              <button
                type="button"
                className="icon-btn"
                onClick={() => setNewSetOpen(false)}
              >
                ×
              </button>
            </header>
            <form className="modal-body" onSubmit={(e) => void onCreateSet(e)}>
              <label className="field">
                <span>{t("rules.addModeLabel")}</span>
                <GlassSeg
                  value={newSetKind}
                  ariaLabel={t("rules.addModeLabel")}
                  onChange={(value) => setNewSetKind(value as "local" | "remote")}
                  options={[
                    { value: "local", label: t("rules.addModeLocal") },
                    { value: "remote", label: t("rules.addModeRemote") },
                  ]}
                />
              </label>
              <label className="field">
                <span>{t("rules.setName")}</span>
                <input
                  autoCapitalize="off"
                  autoCorrect="off"
                  spellCheck={false}
                  value={newSetName}
                  onChange={(e) => setNewSetName(e.target.value)}
                  placeholder={t("rules.setNamePhExample")}
                  autoFocus
                  maxLength={64}
                />
              </label>
              {newSetKind === "remote" && (
                <label className="field">
                  <span>{t("rules.addModeRemote")}</span>
                  <input
                    autoCapitalize="off"
                    autoCorrect="off"
                    spellCheck={false}
                    value={newSetUrl}
                    onChange={(e) => setNewSetUrl(e.target.value)}
                    placeholder="https://example.com/rules.json"
                  />
                </label>
              )}
              {/* Route choice for BOTH kinds — local and remote sets support
                  the same whole-set strategies (Mixed stays an emergent
                  per-rule state, not a creation choice). */}
              <label className="field">
                <span>{t("rules.routeLabel")}</span>
                <div className="rules-route-seg">
                  <GlassSeg
                    value={newSetTarget}
                    ariaLabel={t("rules.routeStrategyAria")}
                    onChange={(value) => setNewSetTarget(value as SetRoutePick)}
                    options={[
                      { value: "proxy", label: t("rules.targetProxy") },
                      { value: "direct", label: t("rules.targetDirect") },
                      { value: "block", label: t("rules.targetBlock") },
                      { value: "node", label: t("rules.strategyNode") },
                      { value: "filter", label: t("rules.strategyFilter") },
                      { value: "subscription", label: t("rules.strategySubscription") },
                      { value: "chain", label: t("rules.targetChain") },
                    ]}
                  />
                </div>
              </label>
              {newSetTarget === "node" && (
                <div className="field rule-node-pick">
                  <div className="batch-route-label-row">
                    <span>{t("rules.pickNode")}</span>
                    <span className="field-hint muted" style={{ margin: 0 }}>
                      {t("rules.pickedCount", { n: newSetNodeIds.length })}
                    </span>
                  </div>
                  {nodes.length === 0 ? (
                    <p className="muted" style={{ margin: 0, fontSize: 12 }}>
                      {t("rules.noNodes")}
                    </p>
                  ) : (
                    <>
                      <input
                        autoCapitalize="off"
                        autoCorrect="off"
                        spellCheck={false}
                        className="search"
                        value={newSetNodeQuery}
                        onChange={(e) => setNewSetNodeQuery(e.target.value)}
                        placeholder={t("rules.pickNodePh")}
                      />
                      <div
                        className="solid-select solid-select-list node-multi-list"
                        role="listbox"
                        aria-label={t("rules.pickNode")}
                        aria-multiselectable="true"
                      >
                        {newSetPickerNodes.map((n) => {
                          const picked = newSetNodeIds.includes(n.id);
                          return (
                            <button
                              key={n.id}
                              type="button"
                              role="option"
                              aria-selected={picked}
                              className={`solid-select-option node-multi-option${picked ? " active" : ""}`}
                              {...nodeTip(n, t)}
                              onClick={() =>
                                setNewSetNodeIds(toggleInList(newSetNodeIds, n.id))
                              }
                            >
                              <span className="node-multi-check" aria-hidden />
                              <span className="node-multi-name">{n.name}</span>
                            </button>
                          );
                        })}
                        {newSetPickerNodes.length === 0 && (
                          <p className="muted" style={{ margin: 0, fontSize: 12, padding: "0.45rem 0.6rem" }}>
                            {t("rules.nodePickEmpty")}
                          </p>
                        )}
                      </div>
                    </>
                  )}
                </div>
              )}
              {newSetTarget === "chain" && (
                <div className="field rule-chain-pick">
                  <span>{t("rules.pickChain")}</span>
                  {chains.length === 0 ? (
                    <p className="muted" style={{ margin: 0, fontSize: 12 }}>
                      {t("rules.noChains")}
                    </p>
                  ) : (
                    <SolidSelect
                      value={newSetChainId}
                      onChange={setNewSetChainId}
                      aria-label={t("rules.pickChain")}
                      options={[
                        { value: "", label: t("rules.needChain") },
                        ...chains.map((c) => ({
                          value: c.id,
                          label: c.name,
                        })),
                      ]}
                    />
                  )}
                </div>
              )}
              {newSetTarget === "subscription" &&
                renderSubscriptionPicker(newSetSubscriptionId, setNewSetSubscriptionId)}
              {newSetTarget === "subscription" && (
                <p className="muted" style={{ fontSize: 12, margin: 0 }}>
                  {t("rules.createSetSubscriptionHint")}
                </p>
              )}
              {/* Compound rule: once a subscription is picked, the keywords
                  narrow inside it. */}
              {newSetTarget === "subscription" &&
                newSetSubscriptionId.trim() &&
                renderSubscriptionKeywords({
                  include: newSetSmartInclude,
                  exclude: newSetSmartExclude,
                  onInclude: setNewSetSmartInclude,
                  onExclude: setNewSetSmartExclude,
                  overlap: newSetKeywordOverlap,
                  matchCount: newSetSubscriptionMatchCount,
                })}
              {newSetTarget === "filter" && (
                <div className="field rule-smart-filters">
                  <p className="muted" style={{ margin: "0 0 8px", fontSize: 12 }}>
                    {t("rules.createSetFilterHint")}
                  </p>
                  <label className="field" style={{ marginBottom: 8 }}>
                    <span>{t("rules.smartInclude")}</span>
                    <input
                      autoCapitalize="off"
                      autoCorrect="off"
                      spellCheck={false}
                      value={newSetSmartInclude}
                      onChange={(e) => setNewSetSmartInclude(e.target.value)}
                      placeholder={t("rules.smartIncludePh")}
                    />
                  </label>
                  <label className="field" style={{ marginBottom: 8 }}>
                    <span>{t("rules.smartExclude")}</span>
                    <input
                      autoCapitalize="off"
                      autoCorrect="off"
                      spellCheck={false}
                      value={newSetSmartExclude}
                      onChange={(e) => setNewSetSmartExclude(e.target.value)}
                      placeholder={t("rules.smartExcludePh")}
                    />
                  </label>
                  {newSetKeywordOverlap.length > 0 ? (
                    <p className="banner error" style={{ margin: 0, fontSize: 12 }}>
                      {t("rules.smartKeywordConflict", {
                        k: newSetKeywordOverlap.join("、"),
                      })}
                    </p>
                  ) : (
                    <p
                      className="muted"
                      style={{
                        margin: 0,
                        fontSize: 12,
                        color:
                          newSetSmartMatchCount === 0
                            ? "var(--danger, #e55)"
                            : undefined,
                      }}
                    >
                      {t("rules.smartMatchCount", { n: newSetSmartMatchCount })}
                    </p>
                  )}
                </div>
              )}
              {newSetTarget === "node" && (
                <p className="muted" style={{ fontSize: 12, margin: 0 }}>
                  {t("rules.createSetNodeHint")}
                </p>
              )}
              {newSetTarget !== "block" && (
                <label className="field">
                  <span>{t("rules.setMenuDnsTitle")}</span>
                  <GlassSeg
                    value={newSetDnsStrategy}
                    ariaLabel={t("rules.setMenuDnsTitle")}
                    onChange={(value) => {
                      setNewSetDnsTouched(true);
                      setNewSetDnsStrategy(value as RuleSetDnsStrategy);
                    }}
                    options={[
                      { value: "local", label: dnsStrategyLabel("local") },
                      { value: "domestic", label: dnsStrategyLabel("domestic") },
                      { value: "remote", label: dnsStrategyLabel("remote") },
                    ]}
                  />
                </label>
              )}
              {newSetKind === "remote" && (
                <>
                  <label className="field">
                    <span>{t("rules.autoUpdate")}</span>
                    <GlassSeg
                      value={newSetUpdateInterval}
                      ariaLabel={t("rules.autoUpdate")}
                      onChange={(value) =>
                        setNewSetUpdateInterval(
                          value as "disabled" | "1h" | "12h" | "24h",
                        )
                      }
                      options={[
                        { value: "disabled", label: t("rules.autoUpdateDisabled") },
                        { value: "1h", label: t("rules.autoUpdate1h") },
                        { value: "12h", label: t("rules.autoUpdate12h") },
                        { value: "24h", label: t("rules.autoUpdate24h") },
                      ]}
                    />
                  </label>
                </>
              )}
              <p className="muted" style={{ fontSize: 12, margin: 0 }}>
                {newSetKind === "remote"
                  ? t("rules.newSetRemoteHint")
                  : t("rules.newSetLocalHint")}
              </p>
              <footer className="modal-footer">
                <GlassButton disabled={newSetBusy} onClick={() => setNewSetOpen(false)}>
                  {t("common.cancel")}
                </GlassButton>
                <GlassButton
                  type="submit"
                  variant="primary"
                  disabled={
                    newSetBusy ||
                    !newSetName.trim() ||
                    (newSetKind === "remote" && !newSetUrl.trim()) ||
                    (newSetTarget === "node" &&
                      (nodes.length === 0 || newSetNodeIds.length === 0)) ||
                    (newSetTarget === "subscription" && !newSetSubscriptionId.trim()) ||
                    newSetKeywordOverlap.length > 0
                  }
                >
                  {newSetBusy ? t("rules.creating") : t("rules.create")}
                </GlassButton>
              </footer>
            </form>
          </div>
        </div>
      )}

      {editSetTarget && (
        <div
          className="modal-backdrop"
        >
          <div className="modal rules-form-modal edit-set-modal">
            <header className="modal-header">
              <h2>{t("rules.editSetTitle")}</h2>
              <button
                type="button"
                className="icon-btn"
                disabled={editSetBusy}
                onClick={() => setEditSetTarget(null)}
              >
                ×
              </button>
            </header>
            <form className="modal-body" onSubmit={(e) => void onEditSet(e)}>
              <div className="edit-set-field-row">
                <label className="field edit-set-field-main">
                  <span>{t("rules.setName")}</span>
                  <input
                    autoCapitalize="off"
                    autoCorrect="off"
                    spellCheck={false}
                    value={editSetName}
                    onChange={(e) => setEditSetName(e.target.value)}
                    autoFocus
                    maxLength={64}
                  />
                </label>
                {editSetTarget.strategy !== "block" && (
                  <label className="field edit-set-field-side">
                    <span>{t("rules.setMenuDnsTitle")}</span>
                    <GlassSeg
                      value={editSetDnsStrategy}
                      ariaLabel={t("rules.setMenuDnsTitle")}
                      onChange={(value) =>
                        setEditSetDnsStrategy(value as RuleSetDnsStrategy)
                      }
                      options={[
                        { value: "local", label: dnsStrategyLabel("local") },
                        { value: "domestic", label: dnsStrategyLabel("domestic") },
                        { value: "remote", label: dnsStrategyLabel("remote") },
                      ]}
                    />
                  </label>
                )}
              </div>
              {editSetTarget.remote && (
                <div className="edit-set-field-row">
                  <label className="field edit-set-field-main">
                    <span>{t("rules.addModeRemote")}</span>
                    <input
                      autoCapitalize="off"
                      autoCorrect="off"
                      spellCheck={false}
                      value={editSetUrl}
                      onChange={(e) => setEditSetUrl(e.target.value)}
                      placeholder="https://example.com/rules.json"
                      disabled={editSetTarget.resettable}
                    />
                    {editSetTarget.resettable && (
                      <span className="field-hint muted">
                        {t("rules.systemUrlLocked")}
                      </span>
                    )}
                  </label>
                  <label className="field edit-set-field-side">
                    <span>{t("rules.autoUpdate")}</span>
                    <GlassSeg
                      value={editSetUpdateInterval}
                      ariaLabel={t("rules.autoUpdate")}
                      onChange={(value) =>
                        setEditSetUpdateInterval(
                          value as "disabled" | "1h" | "12h" | "24h",
                        )
                      }
                      options={[
                        { value: "disabled", label: t("rules.autoUpdateDisabled") },
                        { value: "1h", label: t("rules.autoUpdate1h") },
                        { value: "12h", label: t("rules.autoUpdate12h") },
                        { value: "24h", label: t("rules.autoUpdate24h") },
                      ]}
                    />
                  </label>
                </div>
              )}
              <div className="edit-set-route-block">
                <div className="batch-route-label-row">
                  <span>{t("rules.batchRouteLabel")}</span>
                </div>
                <GlassSeg
                  value={editSetRouteTarget}
                  ariaLabel={t("rules.batchRouteLabel")}
                  onChange={(value) => setEditSetRouteTarget(value as RuleTarget | "mixed")}
                  options={[
                    { value: "mixed", label: t("rules.strategySmart") },
                    { value: "proxy", label: t("rules.targetProxy") },
                    { value: "direct", label: t("rules.targetDirect") },
                    { value: "block", label: t("rules.targetBlock") },
                    { value: "node", label: t("rules.strategyNode") },
                    { value: "smart", label: t("rules.strategyFilter") },
                    { value: "subscription", label: t("rules.targetSubscriptionShort") },
                    { value: "chain", label: t("rules.targetChainShort") },
                  ]}
                />
                {/* One constant-height line below the picker: set meta when the
                    pick matches the current route, the overwrite warning in
                    red once it deviates — same slot, so nothing below moves. */}
                <p className="edit-set-status-line">
                  {editSetRouteUnchanged(editSetTarget) ? (
                    <span className="muted">
                      {[
                        t("rules.currentRouteHint", { current: strategyLabel(editSetTarget.strategy) }),
                        t("rules.rulesCount", { n: editSetTarget.rule_count }),
                        editSetTarget.builtin
                          ? t("rules.builtin")
                          : editSetTarget.remote
                            ? t("rules.originRemote")
                            : t("rules.originLocal"),
                        editSetTarget.remote
                          ? `${t("rules.lastUpdated")} ${fmtDatTime(editSetTarget.remote.last_update ?? null)}`
                          : null,
                      ]
                        .filter(Boolean)
                        .join(" · ")}
                    </span>
                  ) : (
                    <span className="edit-set-status-warn">
                      {editSetTarget.remote
                        ? `${t("rules.batchRemoteHint", { name: editSetTarget.name })} ${strategyLabel(editSetRouteTarget)}`
                        : `${t("rules.batchHint", {
                            name: editSetTarget.name,
                            n: editSetTarget.rule_count,
                          })} ${strategyLabel(editSetRouteTarget)}`}
                    </span>
                  )}
                </p>
              </div>
              <div className="route-target-params">
                {editSetRouteTarget === "mixed" && (
                  <p className="route-target-params-empty">{t("rules.mixedSetHint")}</p>
                )}
                {editSetRouteTarget === "proxy" && (
                  <p className="route-target-params-empty">{t("rules.targetProxyDesc")}</p>
                )}
                {editSetRouteTarget === "direct" && (
                  <p className="route-target-params-empty">{t("rules.targetDirectDesc")}</p>
                )}
                {editSetRouteTarget === "block" && (
                  <p className="route-target-params-empty">{t("rules.targetBlockDesc")}</p>
                )}
                {editSetRouteTarget === "node" && (
                  <div className="field rule-node-pick">
                    <div className="batch-route-label-row">
                      <span>{t("rules.pickNode")}</span>
                      <span className="field-hint muted" style={{ margin: 0 }}>
                        {t("rules.pickedCount", { n: editSetNodeIds.length })}
                      </span>
                    </div>
                    {nodes.length === 0 ? (
                      <p className="muted" style={{ margin: 0, fontSize: 12 }}>
                        {t("rules.noNodes")}
                      </p>
                    ) : (
                      <>
                        <input
                          autoCapitalize="off"
                          autoCorrect="off"
                          spellCheck={false}
                          className="search"
                          value={editSetNodeQuery}
                          onChange={(e) => setEditSetNodeQuery(e.target.value)}
                          placeholder={t("rules.pickNodePh")}
                        />
                        {/* Multi-pick: 1 selection = classic single pin,
                            2+ = whole-set explicit pool. Picked rows pin to
                            the top with a leading checkbox. */}
                        <div
                          className="solid-select solid-select-list node-multi-list"
                          role="listbox"
                          aria-label={t("rules.pickNode")}
                          aria-multiselectable="true"
                        >
                          {editSetPickerNodes.map((n) => {
                            const picked = editSetNodeIds.includes(n.id);
                            return (
                              <button
                                key={n.id}
                                type="button"
                                role="option"
                                aria-selected={picked}
                                className={`solid-select-option node-multi-option${picked ? " active" : ""}`}
                                {...nodeTip(n, t)}
                                onClick={() =>
                                  setEditSetNodeIds(toggleInList(editSetNodeIds, n.id))
                                }
                              >
                                <span className="node-multi-check" aria-hidden />
                                <span className="node-multi-name">{n.name}</span>
                              </button>
                            );
                          })}
                          {editSetPickerNodes.length === 0 && (
                            <p className="muted" style={{ margin: 0, fontSize: 12, padding: "0.45rem 0.6rem" }}>
                              {t("rules.nodePickEmpty")}
                            </p>
                          )}
                        </div>
                      </>
                    )}
                  </div>
                )}
                {editSetRouteTarget === "smart" && (
                  <div className="field rule-smart-filters">
                    <div className="edit-set-smart-row">
                      <label className="field">
                        <span>{t("rules.smartInclude")}</span>
                        <input
                          autoCapitalize="off"
                          autoCorrect="off"
                          spellCheck={false}
                          value={editSetSmartInclude}
                          onChange={(e) => setEditSetSmartInclude(e.target.value)}
                          placeholder={t("rules.smartIncludePh")}
                        />
                      </label>
                      <label className="field">
                        <span>{t("rules.smartExclude")}</span>
                        <input
                          autoCapitalize="off"
                          autoCorrect="off"
                          spellCheck={false}
                          value={editSetSmartExclude}
                          onChange={(e) => setEditSetSmartExclude(e.target.value)}
                          placeholder={t("rules.smartExcludePh")}
                        />
                      </label>
                    </div>
                    {editSetKeywordOverlap.length > 0 ? (
                      <p className="banner error" style={{ margin: 0, fontSize: 12 }}>
                        {t("rules.smartKeywordConflict", {
                          k: editSetKeywordOverlap.join("、"),
                        })}
                      </p>
                    ) : (
                      <p
                        className="muted"
                        style={{
                          margin: 0,
                          fontSize: 12,
                          color:
                            editSetSmartMatchCount === 0
                              ? "var(--danger, #e55)"
                              : undefined,
                        }}
                      >
                        {t("rules.smartMatchCount", { n: editSetSmartMatchCount })}
                      </p>
                    )}
                  </div>
                )}
                {editSetRouteTarget === "chain" && (
                  <div className="field rule-chain-pick">
                    <span>{t("rules.pickChain")}</span>
                    {chains.length === 0 ? (
                      <p className="muted" style={{ margin: 0, fontSize: 12 }}>
                        {t("rules.noChains")}
                      </p>
                    ) : (
                      <>
                        <input
                          autoCapitalize="off"
                          autoCorrect="off"
                          spellCheck={false}
                          className="search"
                          value={editSetChainQuery}
                          onChange={(e) => setEditSetChainQuery(e.target.value)}
                          placeholder={t("rules.pickChainPh")}
                        />
                        <SolidSelect
                          list
                          value={editSetChainId}
                          onChange={setEditSetChainId}
                          aria-label={t("rules.pickChain")}
                          options={[
                            { value: "", label: t("rules.needChain") },
                            ...editSetFilteredChains.map((c) => ({
                              value: c.id,
                              label: c.name,
                            })),
                          ]}
                        />
                      </>
                    )}
                    {chains.length > 0 && (
                      <div className="edit-set-chain-hops">
                        <span className="muted">{t("rules.chainHopsLabel")}</span>
                        {editSetChainHopLabels && editSetChainHopLabels.length > 0 ? (
                          <div className="edit-set-chain-hops-flow">
                            {editSetChainHopLabels.map((label, i) => (
                              <Fragment key={`${label}-${i}`}>
                                {i > 0 && (
                                  <span className="edit-set-chain-hop-arrow" aria-hidden>
                                    →
                                  </span>
                                )}
                                <span className="edit-set-chain-hop-chip">{label}</span>
                              </Fragment>
                            ))}
                          </div>
                        ) : (
                          <span className="muted edit-set-chain-hops-empty">
                            {t("rules.chainHopsEmpty")}
                          </span>
                        )}
                      </div>
                    )}
                  </div>
                )}
                {editSetRouteTarget === "subscription" && (
                  <>
                    {renderSubscriptionPicker(
                      editSetSubscriptionId,
                      setEditSetSubscriptionId,
                      editSetTarget.subscription_name,
                    )}
                    <p className="route-target-params-empty">
                      {t("rules.targetSubscriptionDesc")}
                    </p>
                    {/* Compound rule: once a subscription is picked, the
                        keywords narrow inside it. */}
                    {editSetSubscriptionId.trim() &&
                      renderSubscriptionKeywords({
                        include: editSetSmartInclude,
                        exclude: editSetSmartExclude,
                        onInclude: setEditSetSmartInclude,
                        onExclude: setEditSetSmartExclude,
                        overlap: editSetKeywordOverlap,
                        matchCount: editSetSubscriptionMatchCount,
                        sideBySide: true,
                      })}
                  </>
                )}
              </div>

              <footer className="modal-footer">
                <GlassButton disabled={editSetBusy} onClick={() => setEditSetTarget(null)}>
                  {t("common.cancel")}
                </GlassButton>
                <GlassButton
                  type="submit"
                  variant="primary"
                  disabled={
                    editSetBusy ||
                    !editSetHasChanges() ||
                    !editSetName.trim() ||
                    (!!editSetTarget.remote && !editSetUrl.trim()) ||
                    (editSetRouteTarget === "node" && editSetNodeIds.length === 0) ||
                    (editSetRouteTarget === "chain" && !editSetChainId.trim()) ||
                    (editSetRouteTarget === "subscription" &&
                      !editSetSubscriptionId.trim()) ||
                    editSetKeywordOverlap.length > 0
                  }
                >
                  {editSetBusy ? t("common.saving") : t("common.save")}
                </GlassButton>
              </footer>
            </form>
          </div>
        </div>
      )}
    </>
  );

  if (embedded) {
    return <div className="settings-embed rules-embed">{body}</div>;
  }
  return <div className="page">{body}</div>;
}
