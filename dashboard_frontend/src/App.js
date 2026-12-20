import React, { useState } from "react";
import {
  LayoutGrid,
  Radio,
  ShieldBan,
  History,
  Boxes,
  Menu,
  X,
  Download,
  Activity,
  ChevronRight,
  Search,
  ArrowRight,
  ShieldAlert,
  Server,
  ChevronDown,
  Clock3,
} from "lucide-react";
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  CartesianGrid,
  XAxis,
  YAxis,
  Tooltip,
} from "recharts";
import { empty, useFeed } from "./feed";
import "./App.css";

const pages = [
  "Overview",
  "Active threats",
  "Blocked IPs",
  "Event history",
  "Blockchain",
];
const icons = [LayoutGrid, Radio, ShieldBan, History, Boxes];
const colors = [
  "#6856ed",
  "#21b9ab",
  "#ffac52",
  "#598ded",
  "#ee7398",
  "#9da8c0",
];
const name = (s) =>
  ({
    PortScan: "Port scan",
    SYN_FLOOD: "SYN flood",
    "SSH-Patator": "SSH brute force",
  })[s] ||
  s?.replaceAll("_", " ") ||
  "Unknown";
const stamp = (s) => s?.replace("T", " ") || "—";
const conf = (v) =>
  typeof v === "number" ? Number((100 * v).toFixed(1)) + "%" : "—";

function Charts({ data }) {
  const [range, setRange] = useState(60);
  const series = data.timeline;
  const end = Date.parse(series.at(-1)?.timestamp.replace(" ", "T") + "Z");
  const lookup = new Map(series.map((x) => [x.timestamp, x.count]));
  const points = Number.isFinite(end)
    ? Array.from({ length: range }, (_, i) => {
        const key = new Date(end - (range - 1 - i) * 60000)
          .toISOString()
          .slice(0, 16)
          .replace("T", " ");
        return { time: key.slice(11), sessions: lookup.get(key) ?? 0 };
      })
    : [];
  const entries = Object.entries(data.distribution).sort((a, b) => b[1] - a[1]);
  const total = entries.reduce((s, e) => s + e[1], 0);
  const parts =
    entries.length > 6
      ? [
          ...entries.slice(0, 5),
          ["Other", entries.slice(5).reduce((s, e) => s + e[1], 0)],
        ]
      : entries;
  let offset = 0;
  return (
    <div className="charts">
      <section>
        <div className="row">
          <h2>Threat activity</h2>
          <label className="range">
            <Clock3 size={14} />
            <select
              aria-label="Timeline window"
              value={range}
              onChange={(e) => setRange(+e.target.value)}
            >
              {[15, 30, 60].map((n) => (
                <option value={n} key={n}>
                  {n} min
                </option>
              ))}
            </select>
            <ChevronDown size={14} />
          </label>
        </div>
        <p>
          Sessions per minute
          {points.length > 0 ? " · ending " + series.at(-1).timestamp : ""}
        </p>
        {points.length ? (
          <div className="plot">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart
                data={points}
                margin={{ left: 0, top: 8, right: 14, bottom: 0 }}
              >
                <defs>
                  <linearGradient id="area" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#7562ff" stopOpacity=".36" />
                    <stop
                      offset="100%"
                      stopColor="#7562ff"
                      stopOpacity=".015"
                    />
                  </linearGradient>
                </defs>
                <CartesianGrid
                  vertical={false}
                  stroke="#e4e8f1"
                  strokeDasharray="4 4"
                />
                <XAxis
                  dataKey="time"
                  tickLine={false}
                  axisLine={false}
                  tickMargin={10}
                  minTickGap={26}
                  tick={{ fontSize: 11, fill: "#69768e" }}
                />
                <YAxis
                  width={32}
                  allowDecimals={false}
                  tickLine={false}
                  axisLine={false}
                  tick={{ fontSize: 11, fill: "#69768e" }}
                />
                <Tooltip
                  contentStyle={{
                    borderRadius: 10,
                    border: "1px solid #dde3ed",
                  }}
                />
                <Area
                  dataKey="sessions"
                  isAnimationActive={false}
                  type="monotone"
                  stroke="#6856ed"
                  fill="url(#area)"
                  strokeWidth={2.6}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        ) : (
          <Blank />
        )}
      </section>
      <section>
        <h2>Attack distribution</h2>
        <p>Last {total || 200} completed sessions</p>
        {total ? (
          <div className="mix">
            <div className="ring">
              <svg viewBox="0 0 120 120" aria-hidden="true">
                {parts.map(([k, v], i) => {
                  const share = (v / total) * 100;
                  const start = offset;
                  offset += share;
                  return (
                    <circle
                      key={k}
                      cx="60"
                      cy="60"
                      r="50"
                      stroke={colors[i]}
                      strokeWidth="14"
                      fill="none"
                      pathLength="100"
                      strokeDasharray={
                        Math.max(share - Math.min(0.65, share / 3), 0.01) +
                        " 100"
                      }
                      strokeDashoffset={-start}
                      transform="rotate(-90 60 60)"
                    />
                  );
                })}
              </svg>
              <div>
                <strong>{total}</strong>Sessions
              </div>
            </div>
            <div className="legend">
              {parts.map(([k, v], i) => (
                <div key={k} title={v + " sessions"}>
                  <i style={{ background: colors[i] }} />
                  {name(k)}
                  <b>{+((v * 100) / total).toFixed(1)}%</b>
                </div>
              ))}
            </div>
          </div>
        ) : (
          <Blank />
        )}
      </section>
    </div>
  );
}
function Blank({ children }) {
  return (
    <div className="blank">
      <Activity size={25} />
      {children || "No session data available"}
    </div>
  );
}

export default function App() {
  const [demo, setDemo] = useState(
    () =>
      window.location.protocol === "file:" ||
      new URLSearchParams(window.location.search).get("demo") === "1",
  );
  const [page, setPage] = useState(0),
    [menu, setMenu] = useState(false),
    [query, setQuery] = useState(""),
    [detail, setDetail] = useState(null);
  const feed = useFeed(demo),
    data = feed || empty;
  const { status, blockchain, live_attacks: active } = data;
  const online = feed && ["IDLE", "UNDER_ATTACK"].includes(status.system_state);
  const blocked = (status.blocked_ips || []).map((ip) => ({
    ...status.active_blocks?.[ip],
    src_ip: ip,
  }));
  const history = [...data.recent_attacks].reverse();
  const rows = (
    page === 1
      ? active
      : page === 2
        ? blocked
        : page === 4
          ? history.filter((x) => x.tx_hash)
          : history
  ).filter((x) =>
    [x.src_ip, x.attack_type, name(x.attack_type), x.tx_hash]
      .join(" ")
      .toLowerCase()
      .includes(query.trim().toLowerCase()),
  );
  function go(n) {
    setPage(n);
    setMenu(false);
    setQuery("");
    setDetail(null);
  }
  function changeMode() {
    go(0);
    setDemo(!demo);
    if (window.location.protocol === "file:") return;
    window.history.replaceState(
      null,
      "",
      window.location.pathname + (demo ? "" : "?demo=1"),
    );
  }
  function download() {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(
      new Blob(
        [
          JSON.stringify(
            { source: demo ? "sample" : "websocket", ...data },
            null,
            2,
          ),
        ],
        { type: "application/json" },
      ),
    );
    a.download = "sentinel-" + (demo ? "sample" : "snapshot") + ".json";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }
  const metrics = [
    [
      Activity,
      "Logged sessions",
      feed ? data.timeline.reduce((s, x) => s + x.count, 0) : "—",
      "Up to 500 records",
      3,
    ],
    [
      ShieldAlert,
      "Active threats",
      online ? active.length : "—",
      "Open attack sessions",
      1,
    ],
    [
      ShieldBan,
      "Blocked IPs",
      online ? blocked.length : "—",
      "Currently restricted",
      2,
    ],
    [
      Boxes,
      "Chain height",
      blockchain.connected ? blockchain.block_number?.toLocaleString() : "—",
      blockchain.connected ? "Connected" : "Unavailable",
      4,
    ],
  ];
  return (
    <div
      className="shell"
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          setDetail(null);
          setMenu(false);
        }
      }}
    >
      {menu && (
        <button
          aria-label="Close navigation"
          className="shade"
          onClick={() => setMenu(false)}
        />
      )}
      <aside className={menu ? "open" : ""}>
        <div className="brand">
          <img src={process.env.PUBLIC_URL + "/shield.svg"} alt="" />
          Sentinel
        </div>
        <div className="caption">Monitoring</div>
        <nav>
          {pages.map((s, i) => {
            const Icon = icons[i];
            return (
              <button
                key={s}
                aria-current={page === i ? "page" : undefined}
                onClick={() => go(i)}
              >
                <Icon size={18} />
                {s}
                {i === 1 && online && active.length > 0 && (
                  <em>{active.length}</em>
                )}
              </button>
            );
          })}
        </nav>
        <div className="sensor">
          <Server size={18} />
          Hybrid ML IPS
          <small>
            <i className={online ? "green" : ""} />
            {demo
              ? "Sample data"
              : online
                ? "Sensor online"
                : "Sensor unavailable"}
          </small>
        </div>
      </aside>
      <main>
        <header>
          <button
            className="menu"
            aria-label="Open navigation"
            onClick={() => setMenu(true)}
          >
            <Menu />
          </button>
          <span className="mobileBrand">
            <img src={process.env.PUBLIC_URL + "/shield.svg"} alt="" />
            Sentinel
          </span>
          <span className="crumb">
            Security console <ChevronRight size={14} /> <b>{pages[page]}</b>
          </span>
          <div className="mode">
            <button aria-pressed={!demo} onClick={() => demo && changeMode()}>
              <Radio size={15} />
              Live
            </button>
            <button aria-pressed={demo} onClick={() => !demo && changeMode()}>
              Demo
            </button>
          </div>
        </header>
        <article>
          <div className="row title">
            <div>
              <h1>{page ? pages[page] : "Security overview"}</h1>
              <p>
                {demo
                  ? "Demo · Simulated events"
                  : !feed
                    ? "Waiting for the dashboard service"
                    : online
                      ? "Live feed · " +
                        status.system_state.replaceAll("_", " ")
                      : "Sensor offline · Current status unavailable"}
              </p>
            </div>
            <button className="primary" disabled={!feed} onClick={download}>
              <Download size={16} />
              Export JSON
            </button>
          </div>
          {!demo && !online && (
            <div className="notice">
              {feed
                ? "Check the IPS status file."
                : "Reconnecting to the live feed…"}
              <button onClick={changeMode}>
                Explore demo <ArrowRight size={15} />
              </button>
            </div>
          )}
          {page === 0 && (
            <>
              <div className="metrics">
                {metrics.map(([Icon, label, value, note, target]) => (
                  <button key={label} onClick={() => go(target)}>
                    <span className="metricIcon">
                      <Icon size={20} />
                    </span>
                    {label}
                    <strong>{value}</strong>
                    <small>{note}</small>
                  </button>
                ))}
              </div>
              <Charts data={data} />
            </>
          )}
          {page === 4 && (
            <section className="chain">
              <Boxes />{" "}
              {blockchain.connected
                ? "Connected · Block " + blockchain.block_number
                : "Blockchain unavailable"}
              <p>Only records with transaction hashes appear below.</p>
            </section>
          )}
          <section className="events">
            <div className="row">
              <h2>
                {
                  [
                    "Recent events",
                    "Open sessions",
                    "Current restrictions",
                    "Latest 20 sessions",
                    "Transaction records",
                  ][page]
                }
              </h2>
              {page === 0 ? (
                <button className="link" onClick={() => go(3)}>
                  View all <ArrowRight size={16} />
                </button>
              ) : (
                <label className="search">
                  <Search size={16} />
                  <input
                    aria-label="Filter records"
                    placeholder="Search IP or attack"
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                  />
                </label>
              )}
            </div>
            {!rows.length || (!online && [1, 2].includes(page)) ? (
              <Blank>
                {query
                  ? "No matching records"
                  : !feed
                    ? "Waiting for data"
                    : "No records to display"}
              </Blank>
            ) : (
              <div className="scroll">
                <table>
                  <thead>
                    <tr>
                      <th>Attack type</th>
                      <th>Source IP</th>
                      <th>
                        {page === 1
                          ? "Packets"
                          : page === 2
                            ? "State"
                            : "Confidence"}
                      </th>
                      <th>
                        {page === 1
                          ? "State"
                          : page === 2
                            ? "Unblocks"
                            : "Timestamp"}
                      </th>
                      <th aria-label="Details" />
                    </tr>
                  </thead>
                  <tbody>
                    {rows.slice(0, page ? rows.length : 5).map((x, i) => (
                      <tr key={i} onClick={() => setDetail(x)}>
                        <td>
                          <button onClick={() => setDetail(x)}>
                            <i
                              style={{
                                background:
                                  colors[
                                    Math.max(
                                      0,
                                      Object.keys(data.distribution)
                                        .sort(
                                          (a, b) =>
                                            data.distribution[b] -
                                            data.distribution[a],
                                        )
                                        .indexOf(x.attack_type),
                                    ) % 6
                                  ],
                              }}
                            />
                            {name(x.attack_type)}
                          </button>
                        </td>
                        <td>
                          <code>{x.src_ip}</code>
                        </td>
                        <td>
                          {page === 1
                            ? x.packet_count + " packets"
                            : page === 2
                              ? "Blocked"
                              : conf(x.confidence)}
                        </td>
                        <td>
                          {page === 1
                            ? x.status
                            : page === 2
                              ? x.unblock_time
                                ? new Date(
                                    x.unblock_time * 1000,
                                  ).toLocaleTimeString()
                                : "—"
                              : stamp(x.timestamp)}
                        </td>
                        <td>
                          <ChevronRight size={16} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </article>
      </main>
      {detail && (
        <dialog
          ref={(el) => {
            if (el && !el.open) el.showModal();
          }}
          onCancel={() => setDetail(null)}
          aria-label="Event details"
        >
          <div className="row">
            <h2>Event details</h2>
            <button aria-label="Close details" onClick={() => setDetail(null)}>
              <X />
            </button>
          </div>
          {demo && <p>Simulated event</p>}
          <dl>
            {Object.entries(detail).map(([k, v]) => (
              <div key={k}>
                <dt>{k.replaceAll("_", " ")}</dt>
                <dd>{String(v)}</dd>
              </div>
            ))}
          </dl>
        </dialog>
      )}
    </div>
  );
}
