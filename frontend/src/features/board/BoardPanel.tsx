import { useCallback, useEffect, useState } from "react";
import { api } from "../../api";
import { colors } from "../../theme";
import { useT } from "../../i18n";

/**
 * 共享事实板面板（2026-12-24，Muteki 拆解 L1/L2）。
 *
 * 解决的问题：机制有没有在干活，跑的时候是黑盒 —— 只能等跑完导 JSON。
 * 这里把两件事放进控制台：
 * 1. 指标：已核率 / 重复动作被拦 / 重复率 / 挑战者触发（由 /board 返回）；
 * 2. 消融：这棵树里每条机制**本来**有活干吗（由 /board/ablation 返回，
 *    按台账反算：覆盖键复用、重复派工、未核事实、证据缺失、停滞窗口）。
 *
 * 刻意做成"点一下才算消融"：它会遍历子项目工作区，不该跟着轮询跑。
 */

type BoardMetrics = {
  steps?: number;
  results?: number;
  kinds?: Record<string, number>;
  verified?: number;
  verified_ratio?: number;
  repeated_facts?: number;
  superseded?: number;
  coverage_keys?: number;
  reused_coverage_keys?: number;
  blocked?: number;
  blocked_by?: Record<string, number>;
  repeat_rate?: number;
  since_fact?: number;
  unproven_streak?: number;
  challenge_needed?: boolean;
  challenges?: number;
  challenge_pivots?: number;
};

type AblationItem = {
  name?: string;
  empty?: boolean;
  steps?: number;
  verified?: number;
  kinds?: Record<string, number>;
  would_block_coverage?: number;
  would_block_duplicate?: number;
  would_flag_unverified?: number;
  would_flag_missing_evidence?: number;
  would_challenge?: number;
};

type Ablation = {
  items: AblationItem[];
  aggregate: any;
  verdict: string;
};

function pct(v?: number) {
  return `${Math.round((Number(v) || 0) * 100)}%`;
}

function Metric({ label, value, hint, tone }: { label: string; value: string; hint?: string; tone?: "ok" | "warn" | "mute" }) {
  const color = tone === "warn" ? colors.error : tone === "ok" ? colors.success : colors.ink;
  return (
    <div className="stack" style={{ gap: 2, minWidth: 84 }} title={hint || ""}>
      <span className="serif" style={{ fontSize: 22, color }}>{value}</span>
      <span className="muted" style={{ fontSize: 11 }}>{label}</span>
    </div>
  );
}

type Toolchain = {
  total?: number;
  ok_count?: number;
  missing?: string[];
  build_skipped?: string[];
  broken?: Record<string, string>;
  install_hint?: string;
  line?: string;
};

/** 本机缺件：apt 静默缺件的可见面（2026-12-24）。全局信息，放在事实板底下。 */
function EnvHealth() {
  const { t } = useT();
  const [env, setEnv] = useState<Toolchain | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async (refresh: boolean) => {
    setBusy(true);
    try {
      setEnv(await api.toolchain(refresh));
    } catch {
      setEnv({ missing: [], build_skipped: [] });
    } finally {
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    void load(false);
  }, [load]);

  const missing = env?.missing || [];
  const skipped = env?.build_skipped || [];
  const broken = Object.entries(env?.broken || {});
  const clean = !!env && missing.length === 0 && skipped.length === 0 && broken.length === 0;

  return (
    <div className="stack" style={{ gap: 6, borderTop: "1px solid rgba(0,0,0,.08)", paddingTop: 10 }}>
      <div className="row" style={{ justifyContent: "space-between", alignItems: "baseline" }}>
        <b style={{ fontSize: 13 }}>{t("board.envTitle")}</b>
        <button className="btn btn-ghost" style={{ fontSize: 12 }} onClick={() => load(true)} disabled={busy}>
          {busy ? t("board.scanning") : t("board.envRecheck")}
        </button>
      </div>
      {clean ? (
        <p className="muted" style={{ fontSize: 12, margin: 0 }}>{t("board.envAllOk")}</p>
      ) : null}
      {skipped.length ? (
        <p style={{ fontSize: 12, margin: 0 }}>
          <span className="muted">{t("board.envBuildSkipped")}：</span>
          {skipped.join("、")}
        </p>
      ) : null}
      {broken.length ? (
        <p style={{ fontSize: 12, margin: 0, color: colors.error }}>
          <span className="muted">{t("board.envBroken")}：</span>
          {broken.slice(0, 8).map(([name, why]) => `${name}（${why}）`).join("、")}
        </p>
      ) : null}
      {missing.length ? (
        <p style={{ fontSize: 12, margin: 0 }}>
          <span className="muted">{t("board.envMissing")}（{missing.length}/{env?.total || 0}）：</span>
          {missing.slice(0, 16).join("、")}
          {missing.length > 16 ? ` …+${missing.length - 16}` : ""}
        </p>
      ) : null}
      <p className="muted" style={{ fontSize: 11, margin: 0 }}>{t("board.envHint")}</p>
    </div>
  );
}

export function BoardPanel({ projectId }: { projectId: string }) {
  const { t } = useT();
  const [metrics, setMetrics] = useState<BoardMetrics | null>(null);
  const [ablation, setAblation] = useState<Ablation | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  const loadMetrics = useCallback(async () => {
    try {
      setMetrics(await api.boardMetrics(projectId));
      setErr("");
    } catch (e: any) {
      setErr(String(e?.message || e));
    }
  }, [projectId]);

  useEffect(() => {
    void loadMetrics();
  }, [loadMetrics]);

  const runAblation = async () => {
    setBusy(true);
    setErr("");
    try {
      setAblation((await api.boardAblation(projectId)) as Ablation);
    } catch (e: any) {
      setErr(String(e?.message || e));
    } finally {
      setBusy(false);
    }
  };

  const blocked = Number(metrics?.blocked || 0);
  const verified = Number(metrics?.verified || 0);
  const facts = Number(metrics?.kinds?.fact || 0);

  return (
    <div className="stack" style={{ gap: 14, padding: 4 }}>
      <div className="row" style={{ justifyContent: "space-between", alignItems: "baseline" }}>
        <b style={{ fontSize: 14 }}>{t("board.title")}</b>
        <span className="row" style={{ gap: 8 }}>
          <button className="btn btn-ghost" style={{ fontSize: 12 }} onClick={loadMetrics}>
            {t("board.refresh")}
          </button>
          <button className="btn btn-ghost" style={{ fontSize: 12 }} onClick={runAblation} disabled={busy}>
            {busy ? t("board.scanning") : t("board.ablation")}
          </button>
        </span>
      </div>
      <p className="muted" style={{ fontSize: 12, margin: 0 }}>{t("board.hint")}</p>

      {err ? <p className="error-text" style={{ fontSize: 12 }}>{err}</p> : null}

      <div className="row" style={{ gap: 18, flexWrap: "wrap" }}>
        <Metric label={t("board.steps")} value={String(metrics?.steps || 0)} />
        <Metric
          label={t("board.verified")}
          value={`${verified}/${facts}`}
          hint={t("board.verifiedHint")}
          tone={facts > 0 && verified === facts ? "ok" : undefined}
        />
        <Metric
          label={t("board.blocked")}
          value={String(blocked)}
          hint={t("board.blockedHint")}
        />
        <Metric
          label={t("board.repeatRate")}
          value={pct(metrics?.repeat_rate)}
          hint={t("board.repeatRateHint")}
          tone={blocked > 0 ? "ok" : "mute"}
        />
        <Metric
          label={t("board.challenges")}
          value={String(metrics?.challenges || 0)}
          hint={t("board.challengesHint")}
        />
        <Metric
          label={t("board.stall")}
          value={String(metrics?.since_fact || 0)}
          hint={t("board.stallHint")}
          tone={metrics?.challenge_needed ? "warn" : undefined}
        />
      </div>

      {metrics?.challenge_needed ? (
        <p style={{ fontSize: 12, margin: 0, color: colors.error }}>{t("board.challengeNeeded")}</p>
      ) : null}

      {ablation ? (
        <div className="stack" style={{ gap: 8 }}>
          <b style={{ fontSize: 13 }}>{t("board.ablationTitle")}</b>
          <p className="muted" style={{ fontSize: 12, margin: 0 }}>{ablation.verdict}</p>
          <div style={{ overflowX: "auto" }}>
            <table style={{ width: "100%", fontSize: 12, borderCollapse: "collapse" }}>
              <thead>
                <tr className="muted" style={{ textAlign: "left" }}>
                  <th style={{ padding: "4px 6px" }}>{t("board.colQuestion")}</th>
                  <th style={{ padding: "4px 6px" }}>{t("board.colSteps")}</th>
                  <th style={{ padding: "4px 6px" }}>{t("board.colCoverage")}</th>
                  <th style={{ padding: "4px 6px" }}>{t("board.colDup")}</th>
                  <th style={{ padding: "4px 6px" }}>{t("board.colUnverified")}</th>
                  <th style={{ padding: "4px 6px" }}>{t("board.colMissing")}</th>
                  <th style={{ padding: "4px 6px" }}>{t("board.colStall")}</th>
                </tr>
              </thead>
              <tbody>
                {(ablation.items || []).filter((it) => !it.empty).map((it, idx) => (
                  <tr key={`${it.name || idx}`} style={{ borderTop: "1px solid rgba(0,0,0,.06)" }}>
                    <td style={{ padding: "4px 6px" }}>{it.name || "-"}</td>
                    <td style={{ padding: "4px 6px" }}>{it.steps || 0}</td>
                    <td style={{ padding: "4px 6px" }}>{it.would_block_coverage || 0}</td>
                    <td style={{ padding: "4px 6px" }}>{it.would_block_duplicate || 0}</td>
                    <td style={{ padding: "4px 6px" }}>{it.would_flag_unverified || 0}</td>
                    <td style={{ padding: "4px 6px" }}>{it.would_flag_missing_evidence || 0}</td>
                    <td style={{ padding: "4px 6px" }}>{it.would_challenge || 0}</td>
                  </tr>
                ))}
                {ablation.aggregate && !(ablation.items || []).every((it) => it.empty) ? (
                  <tr style={{ borderTop: "1px solid rgba(0,0,0,.18)", fontWeight: 600 }}>
                    <td style={{ padding: "4px 6px" }}>{t("board.total")}</td>
                    <td style={{ padding: "4px 6px" }}>{ablation.aggregate.steps || 0}</td>
                    <td style={{ padding: "4px 6px" }}>{ablation.aggregate.would_block_coverage || 0}</td>
                    <td style={{ padding: "4px 6px" }}>{ablation.aggregate.would_block_duplicate || 0}</td>
                    <td style={{ padding: "4px 6px" }}>{ablation.aggregate.would_flag_unverified || 0}</td>
                    <td style={{ padding: "4px 6px" }}>{ablation.aggregate.would_flag_missing_evidence || 0}</td>
                    <td style={{ padding: "4px 6px" }}>{ablation.aggregate.would_challenge || 0}</td>
                  </tr>
                ) : null}
              </tbody>
            </table>
          </div>
          {(ablation.items || []).every((it) => it.empty) ? (
            <p className="muted" style={{ fontSize: 12, margin: 0 }}>{t("board.noLedger")}</p>
          ) : null}
        </div>
      ) : null}

      <EnvHealth />
    </div>
  );
}
