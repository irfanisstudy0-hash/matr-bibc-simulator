"""
app_cve.py
----------
SIMULATOR VALIDASI EKSTERNAL (REV 1 — DATA RESMI TESIS 20260819T074327Z): 100 CVE (50 CISA KEV + 50 HIGH-EPSS NON-KEV)
Struktur 14 Tab Lengkap & Transparan:
1. Preal | 2. S | 3. R | 4. M | 5. B | 6. C
7. B1 vs P1 | 8. B2 vs P1 | 9. B3 vs P1
10. KTb (Kendall) | 11. SRho (Spearman) | 12. @5 (nDCG@5) | 13. Macro F1 | 14. SB (Sumber Data)
"""

import math
import os
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from scipy.stats import kendalltau, spearmanr

st.set_page_config(
    page_title="MATR-BIBC — Simulator 100 CVE Eksternal",
    page_icon="🌐",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""
<style>
    .cve-title { font-size: 25px; font-weight: 800; color: #0F172A; margin-bottom: 2px; }
    .cve-sub   { font-size: 14px; color: #475569; margin-bottom: 14px; }
    .card-box  {
        background-color: #F8FAFC; border: 1px solid #CBD5E1;
        border-radius: 8px; padding: 14px; margin-bottom: 12px;
    }
</style>
""", unsafe_allow_html=True)

CSV_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "REAL_100_CVE_OFFICIAL_20260819T074327Z.csv")
)

if not os.path.exists(CSV_PATH):
    st.error(f"File dataset 100 CVE tidak ditemukan di: {CSV_PATH}")
    st.stop()

df_100 = pd.read_csv(CSV_PATH)
df_100["nvd_url"] = df_100["cve_id"].apply(lambda c: f"https://nvd.nist.gov/vuln/detail/{c}")
df_100["epss_api_url"] = df_100["cve_id"].apply(lambda c: f"https://api.first.org/data/v1/epss?cve={c}")

EPSS_RAW_PATH = os.path.join(os.path.dirname(__file__), "epss_scores_100_subset.csv")

@st.cache_data(show_spinner=False)
def load_epss_raw_subset(cve_list: tuple[str, ...]) -> pd.DataFrame:
    if not os.path.exists(EPSS_RAW_PATH):
        return pd.DataFrame(columns=["cve", "epss_raw_csv", "percentile_raw_csv"])
    cve_set = set(cve_list)
    raw = pd.read_csv(EPSS_RAW_PATH, comment="#")
    sub = raw[raw["cve"].isin(cve_set)].copy()
    return sub.rename(columns={"epss": "epss_raw_csv", "percentile": "percentile_raw_csv"})

df_epss_raw = load_epss_raw_subset(tuple(df_100["cve_id"].tolist()))

# Hitung Baseline B1, B2, B3 sesuai Persamaan 3.7 & 3.8 Tesis
# B1 = S (Technical Severity / CVSS)
# B2 = 0.45*S + 0.25*E + 0.20*L + 0.10*A (Exposure E=F, Exploit Likelihood L=EPSS, Local Asset A=Q)
# B3 = 0.50*R + 0.30*F + 0.20*G (Graph Centrality G=B)
df_100["B1_score"] = df_100["S"].round(4)
df_100["B2_score"] = (
    0.45 * df_100["S"]
    + 0.25 * df_100["path_feasibility_F"]
    + 0.20 * df_100["epss"]
    + 0.10 * df_100["criticality_Q"]
).round(4)
df_100["B3_score"] = (
    0.50 * df_100["R"]
    + 0.30 * df_100["path_feasibility_F"]
    + 0.20 * df_100["blast_radius_B"]
).round(4)

CLASSES = ["PRIORITIZE", "VALIDATE_FURTHER", "MONITOR", "DEFER"]


def compute_ndcg_at_5(rel_series: pd.Series, score_series: pd.Series) -> float:
    k = min(5, len(rel_series))
    if k == 0:
        return 0.0
    tmp = pd.DataFrame({"rel": rel_series.values, "score": score_series.values})
    pred_top = tmp.sort_values("score", ascending=False, kind="mergesort").head(k)["rel"].values
    ideal_top = tmp.sort_values("rel", ascending=False, kind="mergesort").head(k)["rel"].values
    dcg = sum((2.0 ** r - 1.0) / math.log2(i + 2) for i, r in enumerate(pred_top))
    idcg = sum((2.0 ** r - 1.0) / math.log2(i + 2) for i, r in enumerate(ideal_top))
    return dcg / idcg if idcg > 0 else 0.0


def _kendall_pair_counts(ref_s: pd.Series, pred_s: pd.Series) -> tuple[int, int, int, int]:
    r_vals = ref_s.tolist()
    p_vals = pred_s.tolist()
    c_cnt = d_cnt = tx_cnt = ty_cnt = 0
    n = len(r_vals)
    for i in range(n):
        for j in range(i + 1, n):
            dr = r_vals[i] - r_vals[j]
            dp = p_vals[i] - p_vals[j]
            if dr == 0 and dp != 0:
                tx_cnt += 1
            elif dp == 0 and dr != 0:
                ty_cnt += 1
            elif dr != 0 and dp != 0:
                if dr * dp > 0:
                    c_cnt += 1
                else:
                    d_cnt += 1
    return c_cnt, d_cnt, tx_cnt, ty_cnt


def eval_baseline_vs_p1(df_sub: pd.DataFrame, base_col: str, base_label: str):
    tau_b = float(kendalltau(df_sub["reference_score"], df_sub[base_col], variant="b").statistic)
    rho_b = float(spearmanr(df_sub["reference_score"], df_sub[base_col]).statistic)
    ndcg_b = compute_ndcg_at_5(df_sub["reference_score"], df_sub[base_col])

    tau_p1 = float(kendalltau(df_sub["reference_score"], df_sub["p1_score"], variant="b").statistic)
    rho_p1 = float(spearmanr(df_sub["reference_score"], df_sub["p1_score"]).statistic)
    ndcg_p1 = compute_ndcg_at_5(df_sub["reference_score"], df_sub["p1_score"])

    comp = pd.DataFrame([
        {"Metode": base_label, "Kendall Tau-b": round(tau_b, 4), "Spearman Rho": round(rho_b, 4), "nDCG@5": round(ndcg_b, 4)},
        {"Metode": "P_real (MATR-BIBC CVE)", "Kendall Tau-b": round(tau_p1, 4), "Spearman Rho": round(rho_p1, 4), "nDCG@5": round(ndcg_p1, 4)},
    ])
    st.table(comp)

    with st.expander(f"🔍 Bedah Cara Hitung Kendall Tau-b, Spearman Rho, & nDCG@5 ({base_label} vs P_real)", expanded=False):
        cb, db, txb, tyb = _kendall_pair_counts(df_sub["reference_score"], df_sub[base_col])
        cp1, dp1, txp1, typ1 = _kendall_pair_counts(df_sub["reference_score"], df_sub["p1_score"])
        denom_b = math.sqrt((cb + db + txb) * (cb + db + tyb)) if (cb + db + txb) > 0 else 1.0
        denom_p1 = math.sqrt((cp1 + dp1 + txp1) * (cp1 + dp1 + typ1)) if (cp1 + dp1 + txp1) > 0 else 1.0
        st.markdown("**1. Cara Hitung Kendall's Tau-b ($\\tau_b = \\frac{C - D}{\\sqrt{(C+D+T_x)(C+D+T_y)}}$):**")
        st.latex(
            rf"\text{{{base_label}}}: \quad \tau_b = \frac{{{cb} - {db}}}{{\sqrt{{({cb}+{db}+{txb})({cb}+{db}+{tyb})}}}} = \frac{{{cb - db}}}{{{denom_b:.2f}}} = \mathbf{{{tau_b:.4f}}}"
        )
        st.latex(
            rf"\text{{P_real}}: \quad \tau_b = \frac{{{cp1} - {dp1}}}{{\sqrt{{({cp1}+{dp1}+{txp1})({cp1}+{dp1}+{typ1})}}}} = \frac{{{cp1 - dp1}}}{{{denom_p1:.2f}}} = \mathbf{{{tau_p1:.4f}}}"
        )

        r_ref = df_sub["reference_score"].rank(ascending=False, method="min")
        r_base = df_sub[base_col].rank(ascending=False, method="min")
        r_p1 = df_sub["p1_score"].rank(ascending=False, method="min")
        sum_d2_b = int(((r_base - r_ref) ** 2).sum())
        sum_d2_p1 = int(((r_p1 - r_ref) ** 2).sum())
        n_m = len(df_sub)
        st.markdown(f"**2. Cara Hitung Spearman's Rho ($\\rho \\approx 1 - \\frac{{6\\sum d_i^2}}{{n(n^2-1)}}$, $n={n_m}$ dengan koreksi tie SciPy):**")
        st.latex(
            rf"\text{{{base_label}}}: \quad \sum d_i^2 = {sum_d2_b} \;\Rightarrow\; \rho_{{\text{{eksak}}}} = \mathbf{{{rho_b:.4f}}} \qquad|\qquad \text{{P_real}}: \quad \sum d_i^2 = {sum_d2_p1} \;\Rightarrow\; \rho_{{\text{{eksak}}}} = \mathbf{{{rho_p1:.4f}}}"
        )

        k_top = min(5, n_m)
        top_b = df_sub.sort_values(base_col, ascending=False).head(k_top).reset_index(drop=True)
        top_id = df_sub.sort_values("reference_score", ascending=False).head(k_top).reset_index(drop=True)
        ndcg_tbl_rows, dcg_b_sum, idcg_b_sum = [], 0.0, 0.0
        for pos_i in range(1, k_top + 1):
            disc_i = math.log2(pos_i + 1)
            rel_b = float(top_b.loc[pos_i - 1, "reference_score"])
            rel_id = float(top_id.loc[pos_i - 1, "reference_score"])
            dcg_i = (2.0 ** rel_b - 1.0) / disc_i
            idcg_i = (2.0 ** rel_id - 1.0) / disc_i
            dcg_b_sum += dcg_i
            idcg_b_sum += idcg_i
            ndcg_tbl_rows.append({
                "Posisi": pos_i,
                f"Top-5 {base_label}": f"{top_b.loc[pos_i - 1, 'thr_id']} ({top_b.loc[pos_i - 1, 'cve_id']})",
                "Rel (P_ref)": rel_b,
                "DCG_i": round(dcg_i, 4),
                "Top-5 Ideal (P_ref)": f"{top_id.loc[pos_i - 1, 'thr_id']} ({top_id.loc[pos_i - 1, 'cve_id']})",
                "Rel Ideal": rel_id,
                "IDCG_i": round(idcg_i, 4),
            })
        st.markdown(f"**3. Cara Hitung nDCG@5 untuk {base_label}:**")
        st.dataframe(pd.DataFrame(ndcg_tbl_rows), use_container_width=True, hide_index=True)
        st.latex(
            rf"\text{{nDCG}}@5_{{\text{{{base_label}}}}} = \frac{{\text{{DCG}}@5}}{{\text{{IDCG}}@5}} = \frac{{{dcg_b_sum:.4f}}}{{{idcg_b_sum:.4f}}} = \mathbf{{{ndcg_b:.4f}}} \qquad (\text{{detail lengkap Model }} P_1 \text{{ ada di Tab 10–12}})"
        )

    st.markdown(f"**Tabel Hasil Perhitungan & Peringkat Lengkap ({len(df_sub)} Baris CVE): {base_label} vs P_real**")
    df_tbl = df_sub[["thr_id", "cve_id", "target_service", "stratum", base_col, "p1_score", "reference_score"]].copy()
    df_tbl["Rank_Base"] = df_tbl[base_col].rank(ascending=False, method="min").astype(int)
    df_tbl["Rank_P1"] = df_tbl["p1_score"].rank(ascending=False, method="min").astype(int)
    df_tbl["Rank_Ref"] = df_tbl["reference_score"].rank(ascending=False, method="min").astype(int)
    df_tbl["Selisih_Rank_Base"] = (df_tbl["Rank_Base"] - df_tbl["Rank_Ref"]).abs()
    df_tbl["Selisih_Rank_P1"] = (df_tbl["Rank_P1"] - df_tbl["Rank_Ref"]).abs()
    st.dataframe(df_tbl.sort_values("Rank_Ref").reset_index(drop=True), use_container_width=True, hide_index=True)

    _rank1_rows = df_sub.loc[df_tbl["Rank_Ref"] == 1]
    if len(_rank1_rows) > 1:
        _r1_ids = ", ".join(_rank1_rows["thr_id"].tolist())
        _r1_score = float(_rank1_rows["reference_score"].iloc[0])
        _r1_pairs = ", ".join(sorted(set(f"{r['target_service']} × {r['mechanism_class']}" for _, r in _rank1_rows.iterrows())))
        st.caption(
            f"ℹ️ **Mengapa `Rank_Ref = 1` berjumlah {len(_rank1_rows)} skenario ({_r1_ids})?** "
            f"Karena semuanya memiliki `reference_score` tertinggi yang sama persis (**`{_r1_score:.2f}`**) "
            f"akibat kombinasi layanan & mekanisme serangan yang identik ({_r1_pairs}). "
            f"Pemeringkatan memakai `method='min'` (*standard competition ranking* untuk skor seri/*ties*, sehingga peringkat berikutnya langsung melompat ke `{len(_rank1_rows) + 1}`), "
            f"dan kondisi *ties* inilah yang ditangani oleh metrik **Kendall's Tau-b ($\\tau_b$)**."
        )

    df_plot = df_sub.sort_values("reference_score", ascending=False).head(15).copy()
    df_plot["rank_ref"] = df_plot["reference_score"].rank(ascending=False, method="min")
    df_plot["rank_p1"] = df_plot["p1_score"].rank(ascending=False, method="min")
    df_plot["rank_base"] = df_plot[base_col].rank(ascending=False, method="min")

    fig = go.Figure()
    fig.add_trace(go.Scatter(x=df_plot["cve_id"], y=df_plot["rank_ref"], mode="lines+markers", name="Acuan Referensi (Ideal)", line=dict(color="#0F172A", width=3)))
    fig.add_trace(go.Scatter(x=df_plot["cve_id"], y=df_plot["rank_p1"], mode="lines+markers", name="P_real (MATR)", line=dict(color="#16A34A", width=2.5)))
    fig.add_trace(go.Scatter(x=df_plot["cve_id"], y=df_plot["rank_base"], mode="lines+markers", name=base_label, line=dict(color="#DC2626", width=2, dash="dot")))
    fig.update_layout(
        title=f"Visualisasi Peringkat Top-15 CVE: {base_label} vs P_real",
        xaxis_title="ID CVE (Diurutkan dari Acuan Referensi Paling Kritis)",
        yaxis_title="Peringkat (1 = Paling Kritis)",
        template="plotly_white",
        height=390,
        legend=dict(orientation="h", yanchor="top", y=-0.22, xanchor="center", x=0.5),
        margin=dict(l=45, r=20, t=55, b=85),
    )
    st.plotly_chart(fig, use_container_width=True, key=f"fig_{base_col}")
    st.caption(
        f"📌 **Cara membaca grafik ini:** Sumbu X adalah 15 CVE teratas menurut Acuan Referensi (garis hitam). "
        f"Semakin dekat garis hijau (**P_real**) mengikuti garis hitam dibanding garis merah putus-putus (**{base_label}**), "
        f"semakin kecil penyimpangan peringkatnya."
    )


def draw_service_topology_graph(highlight_svc: str, chart_key: str, mode: str = "full"):
    """Menggambar Graph Topologi resmi CELL 8-9 (5 layanan & dependensi D01..D04, |S|-1 = 3)."""
    pos = {
        "DMZ": (0.0, 1.5),
        "SVC-AUTH": (1.8, 2.3),
        "SVC-PAY": (3.6, 2.3),
        "SVC-DATA": (5.4, 2.3),
        "SVC-PORTAL": (7.2, 1.5),
        "SVC-SUPP": (3.6, 0.5),
    }
    if mode == "exposure":
        meta = {
            "DMZ": "Internet / VPN / Internal<br>(Entry Point)",
            "SVC-AUTH": "SVC-AUTH<br>F(Internet)=0.6260",
            "SVC-PAY": "SVC-PAY<br>F(Internet)=0.6521",
            "SVC-DATA": "SVC-DATA<br>F(Internet)=0.5685",
            "SVC-PORTAL": "SVC-PORTAL<br>F(Internet)=0.6354",
            "SVC-SUPP": "SVC-SUPP (Terisolasi)<br>F(Internet)=0.5350",
        }
        edges = [
            ("DMZ", "SVC-AUTH", "E07-E10 (0.6260)", "#64748B", "solid"),
            ("DMZ", "SVC-PAY", "E01-E03 (0.6521)", "#64748B", "solid"),
            ("DMZ", "SVC-DATA", "E01-E06 (0.5685)", "#94A3B8", "dot"),
            ("DMZ", "SVC-PORTAL", "E01-E04 (0.6354)", "#94A3B8", "dot"),
            ("DMZ", "SVC-SUPP", "E01-E05 (0.5350)", "#64748B", "solid"),
        ]
        graph_title = f"Graph Topologi CELL 8 — Jalur Exposure E (=F dari N-INTERNET) di B2 (Target Aktif: {highlight_svc} = Merah)"
    else:
        meta = {
            "DMZ": "Internet / VPN / Internal<br>(Entry Point)",
            "SVC-AUTH": "SVC-AUTH<br>Q=1.00 | B/G=1.0000 (3/3)",
            "SVC-PAY": "SVC-PAY<br>Q=0.95 | B/G=0.6667 (2/3)",
            "SVC-DATA": "SVC-DATA<br>Q=0.70 | B/G=0.3333 (1/3)",
            "SVC-PORTAL": "SVC-PORTAL<br>Q=0.45 | B/G=0.0000 (0/3)",
            "SVC-SUPP": "SVC-SUPP (Terisolasi)<br>Q=0.60 | B/G=0.0000 (0/3)",
        }
        edges = [
            ("DMZ", "SVC-AUTH", "F=0.6260", "#94A3B8", "dot"),
            ("DMZ", "SVC-PAY", "F=0.6521", "#94A3B8", "dot"),
            ("DMZ", "SVC-SUPP", "F=0.5350", "#94A3B8", "dot"),
            ("SVC-AUTH", "SVC-PAY", "D01 (0.85)", "#2563EB", "solid"),
            ("SVC-AUTH", "SVC-PORTAL", "D02 (0.75)", "#2563EB", "solid"),
            ("SVC-PAY", "SVC-DATA", "D03 (0.65)", "#2563EB", "solid"),
            ("SVC-DATA", "SVC-PORTAL", "D04 (0.55)", "#2563EB", "solid"),
        ]
        graph_title = f"Graph Topologi & Dependensi D01..D04 (CELL 8-9, |S|-1=3) — Target Aktif: {highlight_svc} = Merah"
    fig = go.Figure()
    annotations = []
    for u, v, lbl, col, dash in edges:
        x0, y0 = pos[u]
        x1, y1 = pos[v]
        fig.add_trace(go.Scatter(
            x=[x0, x1], y=[y0, y1], mode="lines",
            line=dict(color=col, width=2.2 if col == "#2563EB" else 1.5, dash=dash),
            hoverinfo="none", showlegend=False
        ))
        annotations.append(dict(
            x=x1, y=y1, ax=x0, ay=y0, xref="x", yref="y", axref="x", ayref="y",
            showarrow=True, arrowhead=2, arrowsize=1.2, arrowwidth=1.8, arrowcolor=col, standoff=22
        ))
        annotations.append(dict(
            x=(x0 + x1) / 2, y=(y0 + y1) / 2 + 0.14, text=f"<b>{lbl}</b>",
            showarrow=False, font=dict(size=10, color=col)
        ))

    node_x, node_y, node_txt, node_col, node_sz = [], [], [], [], []
    for n, (x, y) in pos.items():
        node_x.append(x)
        node_y.append(y)
        node_txt.append(meta[n])
        if n == highlight_svc:
            node_col.append("#DC2626")
            node_sz.append(34)
        elif n == "DMZ":
            node_col.append("#475569")
            node_sz.append(26)
        else:
            node_col.append("#1D4ED8")
            node_sz.append(28)

    fig.add_trace(go.Scatter(
        x=node_x, y=node_y, mode="markers+text", text=node_txt, textposition="bottom center",
        marker=dict(size=node_sz, color=node_col, line=dict(width=2, color="white")),
        textfont=dict(size=10), hoverinfo="text", showlegend=False
    ))
    fig.update_layout(
        title=graph_title,
        annotations=annotations,
        xaxis=dict(showgrid=False, zeroline=False, showticklabels=False, range=[-0.8, 8.3]),
        yaxis=dict(showgrid=False, zeroline=False, showticklabels=False, range=[-0.2, 3.0]),
        template="plotly_white", height=380, margin=dict(l=10, r=10, t=45, b=10)
    )
    st.plotly_chart(fig, use_container_width=True, key=chart_key)


def draw_architecture_tiers_diagram(highlight_svc: str, chart_key: str):
    """Menggambar diagram Arsitektur Jaringan 3 Zona (Exposure E) & Tier BIA (Criticality A) di bagian paling bawah."""
    fig = go.Figure()
    # 3 Zona Latar (Exposure E)
    zones = [
        (0.8, 2.7, "rgba(254, 226, 226, 0.45)", "TIER-1 BIA: Layanan Kritis<br>(A = 0.95–1.00 | M = 0.95–1.00)"),
        (2.9, 4.8, "rgba(254, 243, 199, 0.45)", "TIER-2 BIA: Layanan Pendukung<br>(A = 0.60–0.70 | M = 0.58–0.70)"),
        (5.0, 6.9, "rgba(219, 234, 254, 0.45)", "TIER-3 BIA: Portal Operasional<br>(A = 0.45 | M = 0.45)"),
    ]
    for x0, x1, fill, zlabel in zones:
        fig.add_shape(type="rect", x0=x0, x1=x1, y0=0.2, y1=2.7, fillcolor=fill, line=dict(color="#CBD5E1", width=1.5), layer="below")
        fig.add_annotation(x=(x0 + x1) / 2, y=2.52, text=f"<b>{zlabel}</b>", showarrow=False, font=dict(size=10, color="#1E293B"))

    nodes = [
        ("Internet", 0.25, 1.45, "Internet /<br>VPN / Internal", "#475569", 28),
        ("SVC-AUTH", 1.75, 1.95, "SVC-AUTH<br>Tier-1 BIA (A=1.00)<br>F(Int)=0.6260", "#1D4ED8", 30),
        ("SVC-PAY", 1.75, 0.90, "SVC-PAY<br>Tier-1 BIA (A=0.95)<br>F(Int)=0.6521", "#1D4ED8", 30),
        ("SVC-DATA", 3.85, 1.95, "SVC-DATA<br>Tier-2 BIA (A=0.70)<br>F(Int)=0.5685", "#0284C7", 28),
        ("SVC-SUPP", 3.85, 0.90, "SVC-SUPP<br>Tier-2 BIA (A=0.60)<br>F(Int)=0.5350", "#0284C7", 28),
        ("SVC-PORTAL", 5.95, 1.45, "SVC-PORTAL<br>Tier-3 BIA (A=0.45)<br>F(Int)=0.6354", "#0D9488", 27),
    ]
    edges = [
        ((0.25, 1.45), (1.75, 1.95)),
        ((0.25, 1.45), (1.75, 0.90)),
        ((1.75, 1.95), (3.85, 1.95)),
        ((1.75, 0.90), (3.85, 0.90)),
        ((3.85, 1.95), (5.95, 1.95)),
        ((3.85, 0.90), (5.95, 0.90)),
    ]
    annotations = []
    for (x0, y0), (x1, y1) in edges:
        fig.add_trace(go.Scatter(x=[x0, x1], y=[y0, y1], mode="lines", line=dict(color="#94A3B8", width=1.6, dash="dot"), hoverinfo="none", showlegend=False))
        annotations.append(dict(x=x1, y=y1, ax=x0, ay=y0, xref="x", yref="y", axref="x", ayref="y", showarrow=True, arrowhead=2, arrowsize=1.1, arrowwidth=1.5, arrowcolor="#64748B", standoff=20))

    nx, ny, ntxt, ncol, nsz = [], [], [], [], []
    for name, x, y, lbl, col, sz in nodes:
        nx.append(x); ny.append(y); ntxt.append(lbl)
        ncol.append("#DC2626" if name == highlight_svc else col)
        nsz.append(sz + 6 if name == highlight_svc else sz)

    fig.add_trace(go.Scatter(
        x=nx, y=ny, mode="markers+text", text=ntxt, textposition="bottom center",
        marker=dict(size=nsz, color=ncol, line=dict(width=2, color="white")),
        textfont=dict(size=9.5), hoverinfo="text", showlegend=False
    ))
    fig.update_layout(
        title=f"Arsitektur Jaringan 3 Zona (Exposure E) & Tier BIA (Criticality A) — Target Aktif: {highlight_svc} (Merah)",
        annotations=annotations,
        xaxis=dict(showgrid=False, zeroline=False, showticklabels=False, range=[-0.2, 7.2]),
        yaxis=dict(showgrid=False, zeroline=False, showticklabels=False, range=[0.0, 2.85]),
        template="plotly_white", height=420, margin=dict(l=10, r=10, t=45, b=10)
    )
    st.plotly_chart(fig, use_container_width=True, key=chart_key)


# --- HEADER ---
st.markdown('<div class="cve-title">🌐 SIMULATOR VALIDASI EKSTERNAL (REV 1 — DATA RESMI TESIS 20260819T074327Z): 100 CVE</div>', unsafe_allow_html=True)
st.markdown('<div class="cve-sub">50 CISA KEV + 50 High-EPSS Non-KEV | Lengkap: Preal, SRMBC, Baseline B1–B3, 4 Metrik Evaluasi, & Sumber Data | <b>Irfan Novanda (24520025)</b></div>', unsafe_allow_html=True)

# --- SIDEBAR ---
with st.sidebar:
    st.header("🎛️ Filter Validasi Eksternal")
    split_filter = st.selectbox(
        "Pilih Split Evaluasi:",
        ["Semua (100 CVE)", "TEST (60 CVE)", "CALIBRATION (20 CVE)", "TRANSFER (20 CVE)"],
        index=1,
    )
    stratum_filter = st.selectbox(
        "Filter Stratum Sumber:",
        ["Semua Stratum", "CISA_KEV", "HIGH_EPSS_NON_KEV"],
    )

    df_view = df_100.copy()
    if split_filter.startswith("TEST"):
        df_view = df_view[df_view["split"] == "TEST"]
    elif split_filter.startswith("CALIBRATION"):
        df_view = df_view[df_view["split"] == "CALIBRATION"]
    elif split_filter.startswith("TRANSFER"):
        df_view = df_view[df_view["split"] == "TRANSFER"]

    if stratum_filter != "Semua Stratum":
        df_view = df_view[df_view["stratum"] == stratum_filter]

    df_view = df_view.reset_index(drop=True)
    df_view["thr_id"] = df_view["no"].apply(lambda n: f"THR-{int(n):03d}")

    st.markdown("---")
    selected_thr = st.selectbox("Pilih Nomor THR (Bedah Rumus):", df_view["thr_id"].tolist())
    cve_row = df_view[df_view["thr_id"] == selected_thr].iloc[0]
    _thr_num = cve_row["thr_id"].replace("THR-", "")
    st.info(
        f"**{cve_row['thr_id']} → {cve_row['cve_id']}** ({cve_row['split']})\n\n"
        f"- **Stratum:** `{cve_row['stratum']}`\n"
        f"- **Layanan:** `{cve_row['target_service']}`\n"
        f"- **CVSS:** `{cve_row['cvss_base_score']}` | **EPSS:** `{cve_row['epss']:.4f}`\n"
        f"- [🔗 Buka di NVD NIST]({cve_row['nvd_url']})"
    )

df_view["Rank_Ref"] = df_view["reference_score"].rank(ascending=False, method="min").astype(int)
df_view["Rank_P1"] = df_view["p1_score"].rank(ascending=False, method="min").astype(int)

def _calc_f1_summary(y_true, y_pred):
    cm_loc = {gt: {pr: 0 for pr in CLASSES} for gt in CLASSES}
    for gt, pr in zip(y_true, y_pred):
        if gt in cm_loc and pr in cm_loc[gt]:
            cm_loc[gt][pr] += 1
    rows_loc, vals_loc = [], []
    for cls in CLASSES:
        tp = cm_loc[cls][cls]
        fp = sum(cm_loc[o][cls] for o in CLASSES if o != cls)
        fn = sum(cm_loc[cls][o] for o in CLASSES if o != cls)
        prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = 2 * prec * rec / (prec + rec) if (prec + rec) > 0 else 0.0
        vals_loc.append(f1)
        rows_loc.append({
            "Kelas": cls,
            "TP": tp,
            "FP": fp,
            "FN": fn,
            "Precision (TP/(TP+FP))": f"{tp}/{tp+fp} = {prec:.4f}" if (tp + fp) > 0 else "0/0 = 0.0000",
            "Recall (TP/(TP+FN))": f"{tp}/{tp+fn} = {rec:.4f}" if (tp + fn) > 0 else "0/0 = 0.0000",
            "F1": round(f1, 4),
        })
    acc_loc = float(sum(1 for a, b in zip(y_true, y_pred) if a == b) / len(y_true)) if len(y_true) > 0 else 0.0
    return cm_loc, rows_loc, sum(vals_loc) / len(CLASSES), acc_loc


# --- 16 TAB LENGKAP (DENGAN 0. SAMPUL) ---
(
    t_sampul, t_preal, t_s, t_r, t_m, t_b, t_c,
    t_b1, t_b2, t_b3,
    t_ktb, t_srho, t_ndcg, t_f1, t_sb, t_kes
) = st.tabs([
    "0. Sampul", "1. Preal", "2. S", "3. R", "4. M", "5. B", "6. C",
    "7. B1 vs CVE", "8. B2 vs CVE", "9. B3 vs CVE",
    "10. KTb (Kendall)", "11. SRho (Spearman)", "12. @5 (nDCG@5)", "13. Macro F1", "14. SB (Sumber Data)", "15. Kesimpulan"
])

# ================= 0. SAMPUL (AUDIT TESIS VS SIMULATOR) =================
with t_sampul:
    st.subheader("0️⃣ Sampul Audit Konsistensi: Angka Resmi Tesis vs Angka Simulator (100 CVE Eksternal)")
    st.caption(
        "Tab ini merangkum seluruh angka metrik utama dari Tab 1–15 dan membandingkannya secara otomatis "
        "terhadap angka resmi pada Naskah Tesis (*OKTOBER 2026*). Kolom `Angka Simulator` dan `Status` "
        "dihitung langsung dari dataset aktif `df_100` (bukan teks statis)."
    )

    def _cve_split_metrics(sub: pd.DataFrame) -> dict:
        tb_b1 = float(kendalltau(sub["reference_score"], sub["S"], variant="b").statistic)
        rh_b1 = float(spearmanr(sub["reference_score"], sub["S"]).statistic)
        nd_b1 = compute_ndcg_at_5(sub["reference_score"], sub["S"])
        tb_p1 = float(kendalltau(sub["reference_score"], sub["p1_score"], variant="b").statistic)
        rh_p1 = float(spearmanr(sub["reference_score"], sub["p1_score"]).statistic)
        nd_p1 = compute_ndcg_at_5(sub["reference_score"], sub["p1_score"])
        _, _, mf1, acc = _calc_f1_summary(sub["reference_decision"].tolist(), sub["p1_decision"].tolist())
        sub_hm = sub[sub["asset_semantic_confidence"].isin(["HIGH", "MEDIUM"])]
        tb_hm = float(kendalltau(sub_hm["reference_score"], sub_hm["p1_score"], variant="b").statistic)
        rh_hm = float(spearmanr(sub_hm["reference_score"], sub_hm["p1_score"]).statistic)
        return {
            "n": len(sub),
            "kev": int((sub["stratum"] == "CISA_KEV").sum()),
            "non_kev": int((sub["stratum"] == "HIGH_EPSS_NON_KEV").sum()),
            "tb_b1": tb_b1, "rh_b1": rh_b1, "nd_b1": nd_b1,
            "tb_p1": tb_p1, "rh_p1": rh_p1, "nd_p1": nd_p1,
            "acc": acc, "mf1": mf1,
            "n_hm": len(sub_hm), "tb_hm": tb_hm, "rh_hm": rh_hm,
        }

    _m_cal = _cve_split_metrics(df_100[df_100["split"] == "CALIBRATION"])
    _m_tst = _cve_split_metrics(df_100[df_100["split"] == "TEST"])
    _m_trn = _cve_split_metrics(df_100[df_100["split"] == "TRANSFER"])
    _cnt_low = int((df_100["asset_semantic_confidence"] == "LOW").sum())
    _cnt_med = int((df_100["asset_semantic_confidence"] == "MEDIUM").sum())
    _cnt_hig = int((df_100["asset_semantic_confidence"] == "HIGH").sum())

    _split_sim = (
        f"CAL {_m_cal['n']} ({_m_cal['kev']}+{_m_cal['non_kev']}), "
        f"TEST {_m_tst['n']} ({_m_tst['kev']}+{_m_tst['non_kev']}), "
        f"TRANSFER {_m_trn['n']} ({_m_trn['kev']}+{_m_trn['non_kev']})"
    )
    _split_ref = "CAL 20 (10+10), TEST 60 (30+30), TRANSFER 20 (10+10)"
    _conf_sim = f"LOW={_cnt_low}, MEDIUM={_cnt_med}, HIGH={_cnt_hig}"
    _conf_ref = "LOW=59, MEDIUM=27, HIGH=14"

    def _audit_status(sim_vals: tuple[float, ...], ref_vals: tuple[float, ...], tol: float = 5e-5) -> str:
        return "100% Sama" if all(abs(a - b) <= tol for a, b in zip(sim_vals, ref_vals)) else "Tidak Sama"

    _audit_rows_cve = [
        {
            "Metrik": "Jumlah & Split (100 CVE)",
            "Angka Resmi Tesis": _split_ref,
            "Angka Simulator": _split_sim,
            "Status": "100% Sama" if _split_sim == _split_ref else "Tidak Sama",
            "Halaman di Tesis": "Hal. 45 (Tabel 3.4), Hal. 78 (Subbab 4.6), Hal. 106 (Lampiran D)",
        },
        {
            "Metrik": "Mapping Confidence (100 CVE)",
            "Angka Resmi Tesis": _conf_ref,
            "Angka Simulator": _conf_sim,
            "Status": "100% Sama" if _conf_sim == _conf_ref else "Tidak Sama",
            "Halaman di Tesis": "Hal. 82 (Subbab 4.6.4)",
        },
        {
            "Metrik": "TEST (n=60) — B1 CVSS",
            "Angka Resmi Tesis": "Tau-b=0.1922, Rho=0.2661, nDCG@5=0.7059",
            "Angka Simulator": f"Tau-b={_m_tst['tb_b1']:.4f}, Rho={_m_tst['rh_b1']:.4f}, nDCG@5={_m_tst['nd_b1']:.4f}",
            "Status": _audit_status((_m_tst["tb_b1"], _m_tst["rh_b1"], _m_tst["nd_b1"]), (0.192233, 0.266099, 0.705923)),
            "Halaman di Tesis": "Hal. 79 (Tabel 4.6), Hal. ix–x, 80, 90, 91",
        },
        {
            "Metrik": "TEST (n=60) — P1 Frozen",
            "Angka Resmi Tesis": "Tau-b=0.7260, Rho=0.8952, nDCG@5=0.9225",
            "Angka Simulator": f"Tau-b={_m_tst['tb_p1']:.4f}, Rho={_m_tst['rh_p1']:.4f}, nDCG@5={_m_tst['nd_p1']:.4f}",
            "Status": _audit_status((_m_tst["tb_p1"], _m_tst["rh_p1"], _m_tst["nd_p1"]), (0.725998, 0.895176, 0.922508)),
            "Halaman di Tesis": "Hal. 79 (Tabel 4.6), Hal. ix–x, 80, 90, 91",
        },
        {
            "Metrik": "TEST (n=60) — Decision Gate P1",
            "Angka Resmi Tesis": "Accuracy=0.6333, Macro-F1=0.4292",
            "Angka Simulator": f"Accuracy={_m_tst['acc']:.4f}, Macro-F1={_m_tst['mf1']:.4f}",
            "Status": _audit_status((_m_tst["acc"], _m_tst["mf1"]), (0.633333, 0.429234)),
            "Halaman di Tesis": "Hal. 80 (Tabel 4.7), Hal. 88, 92",
        },
        {
            "Metrik": f"TEST HIGH+MEDIUM (n={_m_tst['n_hm']}) — P1 Frozen",
            "Angka Resmi Tesis": "Tau-b=0.7064, Rho=0.8562 (n=20)",
            "Angka Simulator": f"Tau-b={_m_tst['tb_hm']:.4f}, Rho={_m_tst['rh_hm']:.4f} (n={_m_tst['n_hm']})",
            "Status": _audit_status((_m_tst["tb_hm"], _m_tst["rh_hm"], float(_m_tst["n_hm"])), (0.706407, 0.856180, 20.0)),
            "Halaman di Tesis": "Hal. 82 (Tabel 4.9), Hal. 83, 90, 92",
        },
        {
            "Metrik": "TRANSFER (n=20) — B1 CVSS",
            "Angka Resmi Tesis": "Tau-b=-0.0170, Rho=-0.0400, nDCG@5=0.6786",
            "Angka Simulator": f"Tau-b={_m_trn['tb_b1']:.4f}, Rho={_m_trn['rh_b1']:.4f}, nDCG@5={_m_trn['nd_b1']:.4f}",
            "Status": _audit_status((_m_trn["tb_b1"], _m_trn["rh_b1"], _m_trn["nd_b1"]), (-0.016956, -0.040031, 0.678575)),
            "Halaman di Tesis": "Hal. 79 (Tabel 4.6), Hal. ix–x, 80, 90, 91",
        },
        {
            "Metrik": "TRANSFER (n=20) — P1 Frozen",
            "Angka Resmi Tesis": "Tau-b=0.5974, Rho=0.7871, nDCG@5=0.9946",
            "Angka Simulator": f"Tau-b={_m_trn['tb_p1']:.4f}, Rho={_m_trn['rh_p1']:.4f}, nDCG@5={_m_trn['nd_p1']:.4f}",
            "Status": _audit_status((_m_trn["tb_p1"], _m_trn["rh_p1"], _m_trn["nd_p1"]), (0.597424, 0.787132, 0.994615)),
            "Halaman di Tesis": "Hal. 79 (Tabel 4.6), Hal. ix–x, 80, 90, 91",
        },
        {
            "Metrik": "TRANSFER (n=20) — Decision Gate P1",
            "Angka Resmi Tesis": "Accuracy=0.7000, Macro-F1=0.4500",
            "Angka Simulator": f"Accuracy={_m_trn['acc']:.4f}, Macro-F1={_m_trn['mf1']:.4f}",
            "Status": _audit_status((_m_trn["acc"], _m_trn["mf1"]), (0.700000, 0.450000)),
            "Halaman di Tesis": "Hal. 80 (Tabel 4.7), Hal. 88, 92",
        },
        {
            "Metrik": f"TRANSFER HIGH+MEDIUM (n={_m_trn['n_hm']}) — P1 Frozen",
            "Angka Resmi Tesis": "Tau-b=0.6251, Rho=0.7565 (n=14)",
            "Angka Simulator": f"Tau-b={_m_trn['tb_hm']:.4f}, Rho={_m_trn['rh_hm']:.4f} (n={_m_trn['n_hm']})",
            "Status": _audit_status((_m_trn["tb_hm"], _m_trn["rh_hm"], float(_m_trn["n_hm"])), (0.625124, 0.756453, 14.0)),
            "Halaman di Tesis": "Hal. 82 (Tabel 4.9), Hal. 83, 90, 92",
        },
    ]

    _df_audit_cve = pd.DataFrame(_audit_rows_cve)
    _ok_cnt_cve = int((_df_audit_cve["Status"] == "100% Sama").sum())
    _tot_cnt_cve = len(_df_audit_cve)
    if _ok_cnt_cve == _tot_cnt_cve:
        st.success(f"✅ **HASIL AUDIT SAMPUL: {_ok_cnt_cve}/{_tot_cnt_cve} Metrik Berstatus `100% Sama`** antara Naskah Tesis Resmi dan Simulator CVE Rev 1.")
    else:
        st.warning(f"⚠️ **HASIL AUDIT SAMPUL: {_ok_cnt_cve}/{_tot_cnt_cve} Metrik `100% Sama`**, terdapat `{_tot_cnt_cve - _ok_cnt_cve}` metrik `Tidak Sama`.")

    st.dataframe(_df_audit_cve, use_container_width=True, hide_index=True)

    _m_view_tb = float(kendalltau(df_view["reference_score"], df_view["p1_score"], variant="b").statistic)
    _m_view_rh = float(spearmanr(df_view["reference_score"], df_view["p1_score"]).statistic)
    _m_view_nd = compute_ndcg_at_5(df_view["reference_score"], df_view["p1_score"])
    _, _, _m_view_mf1, _m_view_acc = _calc_f1_summary(df_view["reference_decision"].tolist(), df_view["p1_decision"].tolist())
    st.info(
        f"📌 **Filter Sidebar Aktif Saat Ini (`{split_filter}` | `{stratum_filter}`, n={len(df_view)}):** "
        f"Tau-b=`{_m_view_tb:.4f}`, Rho=`{_m_view_rh:.4f}`, nDCG@5=`{_m_view_nd:.4f}`, "
        f"Accuracy=`{_m_view_acc:.4f}`, Macro-F1=`{_m_view_mf1:.4f}`."
    )

# ================= 1. PREAL =================
with t_preal:
    st.subheader(f"1️⃣ Skor P_real pada Data CVE Eksternal ($P_{{\\text{{real}}}}$) — `{cve_row['cve_id']}`")
    st.latex(r"P_1^{(\text{CVE})} = 0{,}10\,S + 0{,}25\,R^{(\text{real})} + 0{,}50\,M + 0{,}10\,B + 0{,}05\,C")
    st.markdown(
        "**Keterangan Simbol & Bobot Beku Tesis:** "
        "$S$ = *Technical Severity* (`CVSS/10`, bobot `0.10`) | "
        "$R^{(\\text{real})}$ = *Graph-Derived Reachability* (`EPSS × F`, bobot `0.25`) | "
        "$M$ = *Mission Consequence* (`0.60Q + 0.40D`, bobot `0.50`) | "
        "$B$ = *Blast Radius* (`|D_i| / (|S|-1)`, bobot `0.10`) | "
        "$C$ = *Evidence Confidence* (`1.00`, bobot `0.05`)."
    )

    c1, c2, c3, c4, c5, c6 = st.columns(6)
    c1.metric("0.10 × S", f"{0.10*cve_row['S']:.4f}", f"S={cve_row['S']:.2f}")
    c2.metric("0.25 × R", f"{0.25*cve_row['R']:.4f}", f"R={cve_row['R']:.4f}")
    c3.metric("0.50 × M", f"{0.50*cve_row['M']:.4f}", f"M={cve_row['M']:.4f}")
    c4.metric("0.10 × B", f"{0.10*cve_row['blast_radius_B']:.4f}", f"B={cve_row['blast_radius_B']:.2f}")
    c5.metric("0.05 × C", f"{0.05*cve_row['confidence_C']:.4f}", f"C={cve_row['confidence_C']:.2f}")
    c6.metric("TOTAL P₁", f"{cve_row['p1_score']:.4f}", f"Ref={cve_row['reference_score']:.3f}")

    _vp_label = (
        str(cve_row["vendor"])
        if str(cve_row["vendor"]).strip().lower() == str(cve_row["product"]).strip().lower()
        else f"{cve_row['vendor']} {cve_row['product']}"
    )
    st.code(
        f"Skenario     : {cve_row['thr_id']} -> {cve_row['cve_id']} ({_vp_label})\n"
        f"P1_score     = 0.10({cve_row['S']:.4f}) + 0.25({cve_row['R']:.4f}) + 0.50({cve_row['M']:.4f}) + 0.10({cve_row['blast_radius_B']:.2f}) + 0.05({cve_row['confidence_C']:.2f})\n"
        f"             = {cve_row['p1_score']:.4f} -> Decision P1: {cve_row['p1_decision']} (Ref: {cve_row['reference_decision']})",
        language="text",
    )

    with st.expander(f"📋 Tabel Dataset Eksternal Terfilter ({len(df_view)} Baris CVE Lengkap dengan KHIT)", expanded=True):
        cols_show = ["no", "cve_id", "split", "stratum", "target_service", "cvss_base_score", "consequence_K", "recovery_H", "impact_I", "continuity_T", "p1_score", "reference_score", "p1_decision", "reference_decision", "nvd_url"]
        st.dataframe(
            df_view[cols_show], use_container_width=True, hide_index=True, height=340,
            column_config={"nvd_url": st.column_config.LinkColumn("NVD Link", display_text="🔗 Cek NVD")},
        )
        st.download_button(f"⬇️ Download {len(df_view)} CVE (CSV)", data=df_view.to_csv(index=False).encode("utf-8"), file_name=f"external_cve_{len(df_view)}.csv", mime="text/csv")

    st.markdown("---")
    st.markdown(f"#### ⚖️ Ground Truth Pembanding Resmi: Kunci Jawaban $P_{{\\text{{ref}}}}$ ($KHIT$) untuk `{cve_row['cve_id']}`")
    st.latex(r"P_{\text{ref}} = 0{,}35\,K + 0{,}25\,H + 0{,}20\,I + 0{,}20\,T")
    st.latex(
        rf"P_{{\text{{ref}}}} = (0{{,}}35 \times {cve_row['consequence_K']:.2f}) + (0{{,}}25 \times {cve_row['recovery_H']:.2f}) + (0{{,}}20 \times {cve_row['impact_I']:.2f}) + (0{{,}}20 \times {cve_row['continuity_T']:.2f}) = \mathbf{{{cve_row['reference_score']:.4f}}}"
    )
    st.info(
        f"📌 **Detail Komponen Kunci Jawaban Ground Truth (`{cve_row['cve_id']}`):**\n\n"
        f"- **Layanan Target:** `{cve_row['target_service']}`\n"
        f"- **$K$ (Konsekuensi Bisnis ISO 22301):** `{cve_row['consequence_K']:.2f}`\n"
        f"- **$H$ (Prioritas Pemulihan RTO):** `{cve_row['recovery_H']:.2f}`\n"
        f"- **$I$ (Dampak Teknis Serangan CVSS):** `{cve_row['impact_I']:.2f}`\n"
        f"- **$T$ (Paparan Jaringan NIST SP 800-34):** `{cve_row['continuity_T']:.2f}`\n"
        f"- **Skor Akhir Ground Truth:** `reference_score = {cve_row['reference_score']:.4f}` ➔ **Keputusan Triase Ahli:** `{cve_row['reference_decision']}`"
    )

    st.markdown("---")
    st.markdown(f"**Rekap Perhitungan Manual Akhir $P_{{\\text{{real}},{_thr_num}}}$ ({cve_row['thr_id']} — `{cve_row['cve_id']}`):**")
    st.latex(
        rf"P_{{\\text{{real}},{_thr_num}}} = 0{{,}}10({cve_row['S']:.4f}) + 0{{,}}25({cve_row['R']:.4f}) + 0{{,}}50({cve_row['M']:.4f}) + 0{{,}}10({cve_row['blast_radius_B']:.2f}) + 0{{,}}05({cve_row['confidence_C']:.2f}) = \mathbf{{{cve_row['p1_score']:.4f}}}"
    )
    st.caption("📚 **Referensi Rumus:** Persamaan 3.9 Model MATR-BIBC ($P_1$ pada data CVE eksternal $P_{\\text{real}}$), Bab 3 Tesis; mengintegrasikan standar **FIRST CVSS v3.1**, **FIRST EPSS**, **NIST SP 800-34 Rev.1** (BIA), dan **NIST SP 800-160 Vol.2 Rev.1**.")

# ================= 2. S =================
with t_s:
    st.subheader("2️⃣ Technical Severity ($S$ — Bobot 10%)")
    st.latex(r"S_i = \frac{\text{CVSS\_Base}_i}{10{,}0}")
    st.markdown(
        """
        **Asal-usul nilai $S$:**
        - **Sumber:** Skor **CVSS v3.x Base Score** ($0{,}0 - 10{,}0$) dari **NIST NVD** (dinormalisasi ke rentang $0{,}0 - 1{,}0$ dengan membagi $10$).
        - **Makna:** Mengukur tingkat keparahan teknis *bug* secara global (independen terhadap bisnis perusahaan).
        """
    )
    st.code(f"{cve_row['thr_id']} ({cve_row['cve_id']}) -> CVSS Base = {cve_row['cvss_base_score']} -> S = {cve_row['S']:.4f} (Kontribusi ke P1 = 0.10 × {cve_row['S']:.4f} = {0.10*cve_row['S']:.4f})", language="text")
    fig_s = px.histogram(
        df_view, x="S", color="stratum", nbins=15, barmode="overlay",
        title="Distribusi Skor S (CVSS/10) pada Dataset Terfilter",
        labels={"S": "Technical Severity (S)", "stratum": "Stratum"}
    )
    fig_s.update_layout(height=340)
    st.plotly_chart(fig_s, use_container_width=True, key="cve_s_hist")
    st.dataframe(df_view[["thr_id", "cve_id", "stratum", "mechanism_class", "cvss_base_score", "S"]], use_container_width=True, hide_index=True)

    st.markdown("---")
    st.markdown(f"**Rekap Perhitungan Manual Akhir $S_{{{_thr_num}}}$ ({cve_row['thr_id']} — `{cve_row['cve_id']}`):**")
    st.latex(rf"S_{{{_thr_num}}} = \frac{{{cve_row['cvss_base_score']}}}{{10{{,}}0}} = \mathbf{{{cve_row['S']:.4f}}} \quad (\text{{Kontribusi ke }} P_1 = 0{{,}}10 \times {cve_row['S']:.4f} = {0.10*cve_row['S']:.4f})")
    st.caption("📚 **Referensi Rumus:** **FIRST CVSS v3.1 Specification** (*Common Vulnerability Scoring System*, skala Base Score $0{,}0–10{,}0$ dinormalisasi ke $[0,1]$): https://www.first.org/cvss/v3.1/cvss-v31-specification_r1.pdf")

# ================= 3. R =================
with t_r:
    st.subheader("3️⃣ Reachability Nyata ($R^{(\\text{real})}$ — Bobot 25%, Persamaan 3.1)")
    st.latex(r"R_i^{(\text{real})} = \text{EPSS}_i \times F_{\text{svc}}")
    st.markdown(
        """
        **Mengapa $R^{(\\text{real})}$ adalah perkalian dua faktor?**
        1. **$\\text{EPSS}_i$ (*Exploit Prediction Scoring System*):** Probabilitas ($0 - 1$) bahwa CVE tersebut benar-benar dieksploitasi di internet dalam 30 hari ke depan. Diambil langsung dari feed resmi **FIRST.org EPSS** (`epss_scores-2026-08-26.csv`).
        2. **$F_{\\text{svc}}$ (*Path Feasibility*):** Kelayakan jalur serangan secara topologi jaringan untuk mencapai layanan target di perusahaan uji.
        """
    )
    st.code(
        f"{cve_row['thr_id']} ({cve_row['cve_id']}) | Sumber: {cve_row['attack_source_node']} -> Target: {cve_row['target_service']}:\n"
        f"Jalur Max-Product     : {cve_row['attack_path_nodes']} ({cve_row['attack_path_edges']})\n"
        f"EPSS (FIRST.org)      = {cve_row['epss']:.6f}\n"
        f"Path Feasibility (F)  = {cve_row['path_feasibility_F']:.6f}\n"
        f"R_real = {cve_row['epss']:.6f} × {cve_row['path_feasibility_F']:.6f} = {cve_row['R']:.6f} "
        f"(Kontribusi ke P1 = 0.25 × {cve_row['R']:.6f} = {0.25*cve_row['R']:.6f})",
        language="text",
    )

    f_table = (
        df_100.groupby(["attack_source_node", "target_service", "attack_path_nodes", "attack_path_edges", "path_feasibility_F"])
        .size()
        .reset_index(name="Jumlah CVE")
        .rename(columns={
            "attack_source_node": "Node Sumber",
            "target_service": "Layanan Target",
            "attack_path_nodes": "Jalur Node (Max-Product)",
            "attack_path_edges": "Edge Graf CELL 8",
            "path_feasibility_F": "Path Feasibility (F)",
        })
        .sort_values(["Node Sumber", "Layanan Target"])
        .reset_index(drop=True)
    )
    st.markdown("**1. Tabel Sumber Nilai EPSS Asli (`epss_scores-2026-08-26.csv` — FIRST.org):**")
    st.caption(
        "Menampilkan nilai mentah `epss` dan `percentile` yang diambil langsung dari snapshot file resmi FIRST.org "
        "(`epss_scores-2026-08-26.csv`) serta tautan API langsung ke `api.first.org`."
    )
    epss_view = df_view[["thr_id", "cve_id", "stratum", "epss", "epss_api_url"]].merge(
        df_epss_raw, left_on="cve_id", right_on="cve", how="left"
    )
    st.dataframe(
        epss_view[["thr_id", "cve_id", "stratum", "epss_raw_csv", "percentile_raw_csv", "epss", "epss_api_url"]],
        use_container_width=True,
        hide_index=True,
        column_config={
            "epss_raw_csv": st.column_config.NumberColumn("EPSS (File Asli CSV)", format="%.5f"),
            "percentile_raw_csv": st.column_config.NumberColumn("Percentile (File Asli CSV)", format="%.5f"),
            "epss": st.column_config.NumberColumn("EPSS (Dipakai di R)", format="%.4f"),
            "epss_api_url": st.column_config.LinkColumn("Cek API FIRST.org", display_text="🔗 Cek EPSS"),
        },
    )

    st.markdown("**2. Tabel Asal Nilai $F$ (*Max-Product Path Feasibility* dari Graf `CELL 8`: `E01..E20, D01..D04`):**")
    st.table(f_table.set_index(["Node Sumber", "Layanan Target"]))

    st.markdown("**3. Tabel Perhitungan $R^{(\\text{real})} = \\text{EPSS} \\times F$ pada Dataset Terfilter:**")
    st.dataframe(df_view[["thr_id", "cve_id", "target_service", "epss", "path_feasibility_F", "R"]], use_container_width=True, hide_index=True)

    st.markdown("**4. Grafik Hubungan EPSS (Dunia Nyata) vs $R^{(\\text{real})}$ per Layanan Target:**")
    st.caption(
        "📌 **Apa yang dijelaskan grafik ini?** "
        "Sumbu X adalah probabilitas eksploitasi global (**EPSS** dari FIRST.org) dan sumbu Y adalah jangkauan nyata di jaringan (**R_real = EPSS × F**). "
        "Terlihat titik-titik membentuk garis kemiringan berbeda sesuai pasangan node sumber × layanan target (`F` berkisar antara `0.5350` s.d. `0.8000` dari perkalian bobot edge graf `CELL 8`)."
    )
    fig_r = px.scatter(
        df_view, x="epss", y="R", color="target_service",
        hover_data=["thr_id", "cve_id", "path_feasibility_F"],
        title="Hubungan EPSS (Dunia Nyata) vs R_real (EPSS × F) berdasarkan Layanan Target",
        labels={"epss": "EPSS (FIRST.org)", "R": "R_real = EPSS × F", "target_service": "Layanan Target"}
    )
    fig_r.update_layout(height=400)
    st.plotly_chart(fig_r, use_container_width=True, key="cve_r_scatter")

    st.markdown("---")
    st.markdown(f"**Rekap Perhitungan Manual Akhir $R_{{{_thr_num}}}^{{(\\text{{real}})}}$ ({cve_row['thr_id']} — `{cve_row['cve_id']}`):**")
    st.latex(rf"R_{{{_thr_num}}}^{{(\text{{real}})}} = {cve_row['epss']:.4f} \times {cve_row['path_feasibility_F']:.4f} = \mathbf{{{cve_row['R']:.4f}}} \quad (\text{{Kontribusi ke }} P_1 = 0{{,}}25 \times {cve_row['R']:.4f} = {0.25*cve_row['R']:.4f})")
    st.caption("📚 **Referensi Rumus:** Persamaan 3.1 Bab 3 Tesis; **Jacobs et al. (2021)** *Exploit Prediction Scoring System (EPSS)* (**FIRST.org**, https://www.first.org/epss/) $\\times$ *Path Feasibility* topologi jaringan (**NIST SP 800-30 Rev.1**).")

# ================= 4. M =================
with t_m:
    st.subheader("4️⃣ Mission Consequence ($M$ — Bobot 50%, Persamaan 3.6)")
    st.latex(r"M_i = 0{,}60\,Q_i + 0{,}40\,D_i")
    st.markdown(
        """
        **Darimana nilai $Q$ (*Criticality*) dan $D$ (*Dependency Strength*) berasal?**
        - **$Q$ (*Service Criticality* — bobot 60%):** Diambil dari **Business Impact Analysis (BIA)** mengacu pada [NIST SP 800-34 Rev.1](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-34r1.pdf) dan ISO 22301:2019 Klausul 8.2.2 — mengukur seberapa vital layanan tersebut bagi keberlangsungan operasional & finansial organisasi.
        - **$D$ (*Dependency Strength* — bobot 40%):** Mengukur seberapa kuat layanan lain di organisasi bergantung pada layanan ini agar dapat beroperasi (*upstream dependency*).
        """
    )
    st.code(
        f"Target Layanan: {cve_row['target_service']}\n"
        f"Q (Criticality - 60%) = {cve_row['criticality_Q']:.2f} | D (Dependency - 40%) = {cve_row['dependency_D']:.2f}\n"
        f"M = 0.60({cve_row['criticality_Q']:.2f}) + 0.40({cve_row['dependency_D']:.2f}) = {cve_row['M']:.4f} "
        f"(Kontribusi ke P1 = 0.50 × {cve_row['M']:.4f} = {0.50*cve_row['M']:.4f})",
        language="text",
    )

    m_origin_df = pd.DataFrame([
        {"Layanan": "SVC-AUTH", "Nama Layanan": "Identity & Access Service", "Q (Criticality)": 1.00, "D (Dependency)": 1.00, "M = 0.6Q + 0.4D": 1.00, "Justifikasi BIA (CELL 8 Resmi)": "Tier-1 BIA; Single Point of Failure autentikasi & akses"},
        {"Layanan": "SVC-PAY", "Nama Layanan": "Payment / Transaction Service", "Q (Criticality)": 0.95, "D (Dependency)": 0.95, "M = 0.6Q + 0.4D": 0.95, "Justifikasi BIA (CELL 8 Resmi)": "Tier-1 BIA; transaksi finansial langsung (P1)"},
        {"Layanan": "SVC-DATA", "Nama Layanan": "Data & Analytics Service", "Q (Criticality)": 0.70, "D (Dependency)": 0.70, "M = 0.6Q + 0.4D": 0.70, "Justifikasi BIA (CELL 8 Resmi)": "Tier-2 BIA; pemrosesan data & pelaporan (P2)"},
        {"Layanan": "SVC-SUPP", "Nama Layanan": "Customer / Communication Service", "Q (Criticality)": 0.60, "D (Dependency)": 0.55, "M = 0.6Q + 0.4D": 0.58, "Justifikasi BIA (CELL 8 Resmi)": "Tier-2 BIA; layanan dukungan & komunikasi pelanggan (P2)"},
        {"Layanan": "SVC-PORTAL", "Nama Layanan": "Internal Platform / Portal Service", "Q (Criticality)": 0.45, "D (Dependency)": 0.45, "M = 0.6Q + 0.4D": 0.45, "Justifikasi BIA (CELL 8 Resmi)": "Tier-3 BIA; portal internal operasional (P3)"},
    ])
    st.table(m_origin_df.set_index("Layanan"))

    fig_m = go.Figure()
    fig_m.add_trace(go.Bar(name="Q (Criticality)", x=m_origin_df["Layanan"], y=m_origin_df["Q (Criticality)"], marker_color="#3B82F6"))
    fig_m.add_trace(go.Bar(name="D (Dependency)", x=m_origin_df["Layanan"], y=m_origin_df["D (Dependency)"], marker_color="#10B981"))
    fig_m.add_trace(go.Bar(name="M (Mission Consequence)", x=m_origin_df["Layanan"], y=m_origin_df["M = 0.6Q + 0.4D"], marker_color="#1E3A8A"))
    fig_m.update_layout(barmode="group", title="Perbandingan Nilai Q, D, dan M per Layanan Target", yaxis_range=[0, 1.1], height=350)
    st.plotly_chart(fig_m, use_container_width=True, key="cve_m_bar")

    st.markdown(f"**Tabel Hasil Perhitungan $M_i = 0{{,}}60\\,Q_i + 0{{,}}40\\,D_i$ Lengkap ({len(df_view)} Baris CVE):**")
    df_m_view = df_view[["thr_id", "cve_id", "target_service", "criticality_Q", "dependency_D", "M"]].copy()
    df_m_view["0.60 × Q"] = (0.60 * df_m_view["criticality_Q"]).round(4)
    df_m_view["0.40 × D"] = (0.40 * df_m_view["dependency_D"]).round(4)
    df_m_view["Kontribusi P1 (0.50×M)"] = (0.50 * df_m_view["M"]).round(4)
    st.dataframe(df_m_view, use_container_width=True, hide_index=True)

    st.markdown("---")
    st.markdown(f"**Rekap Perhitungan Manual Akhir $M_{{{_thr_num}}}$ ({cve_row['thr_id']} — `{cve_row['cve_id']}` pada `{cve_row['target_service']}`):**")
    st.latex(
        rf"M_{{{_thr_num}}} = 0{{,}}60({cve_row['criticality_Q']:.2f}) + 0{{,}}40({cve_row['dependency_D']:.2f}) = {0.60*cve_row['criticality_Q']:.4f} + {0.40*cve_row['dependency_D']:.4f} = \mathbf{{{cve_row['M']:.4f}}} \quad (\text{{Kontribusi ke }} P_1 = 0{{,}}50 \times {cve_row['M']:.4f} = {0.50*cve_row['M']:.4f})"
    )
    st.caption("📚 **Referensi Rumus:** Persamaan 3.6 Bab 3 Tesis; **NIST SP 800-34 Rev.1** (*Contingency Planning Guide — Business Impact Analysis / BIA*) & **ISO 22301:2019 Klausul 8.2.2**.")

# ================= 5. B =================
with t_b:
    st.subheader("5️⃣ Lateral Blast Radius ($B$ — Bobot 10%, Persamaan 3.5)")
    st.latex(r"B_i = \frac{|D_i|}{|S| - 1}")
    st.markdown(
        """
        **Keterangan Variabel ($B_i$):**
        - **$|S| = 4$** jumlah *service node* pada graf dependensi (`D01..D04`: `SVC-AUTH`, `SVC-PAY`, `SVC-DATA`, `SVC-PORTAL`), sehingga pembaginya adalah **$|S| - 1 = 3$**.
        - **$|D_i|$** adalah jumlah **layanan hilir (*downstream*)** yang dapat dijangkau via BFS dari layanan target pada graf dependensi `D01..D04`.
        """
    )
    st.code(f"Target Layanan: {cve_row['target_service']} -> Blast Radius B = {cve_row['blast_radius_B']:.4f} (Kontribusi ke P1 = 0.10 × {cve_row['blast_radius_B']:.4f} = {0.10*cve_row['blast_radius_B']:.4f})", language="text")

    b_origin_df = pd.DataFrame([
        {"Layanan Target": "SVC-AUTH", "Jumlah Hilir |D_i|": 3, "Layanan Hilir Terdampak": "SVC-PAY, SVC-DATA, SVC-PORTAL", "Rumus": "3 / 3", "Nilai B": 1.0000},
        {"Layanan Target": "SVC-PAY", "Jumlah Hilir |D_i|": 2, "Layanan Hilir Terdampak": "SVC-DATA, SVC-PORTAL", "Rumus": "2 / 3", "Nilai B": 0.6667},
        {"Layanan Target": "SVC-DATA", "Jumlah Hilir |D_i|": 1, "Layanan Hilir Terdampak": "SVC-PORTAL", "Rumus": "1 / 3", "Nilai B": 0.3333},
        {"Layanan Target": "SVC-SUPP", "Jumlah Hilir |D_i|": 0, "Layanan Hilir Terdampak": "- (Subnet komunikasi terisolasi)", "Rumus": "0 / 3", "Nilai B": 0.0000},
        {"Layanan Target": "SVC-PORTAL", "Jumlah Hilir |D_i|": 0, "Layanan Hilir Terdampak": "- (Leaf node / tidak ada hilir)", "Rumus": "0 / 3", "Nilai B": 0.0000},
    ])
    st.table(b_origin_df.set_index("Layanan Target"))
    fig_b = go.Figure(go.Bar(
        x=b_origin_df["Layanan Target"], y=b_origin_df["Nilai B"],
        text=b_origin_df["Rumus"] + " = " + b_origin_df["Nilai B"].astype(str),
        textposition="auto", marker_color="#F59E0B"
    ))
    fig_b.update_layout(title="Blast Radius (B) per Layanan berdasarkan Dependensi Hilir", yaxis_range=[0, 0.95], height=330)
    st.plotly_chart(fig_b, use_container_width=True, key="cve_b_bar")

    st.markdown(f"**Tabel Hasil Blast Radius ($B_i = |D_i| / (|S|-1)$) Lengkap ({len(df_view)} Baris CVE):**")
    df_b_view = df_view[["thr_id", "cve_id", "target_service", "blast_radius_B"]].copy()
    df_b_view["|D_i| (Hilir)"] = (df_b_view["blast_radius_B"] * 3).round(0).astype(int)
    df_b_view["|S| (Total Layanan)"] = 4
    df_b_view["|S| - 1"] = 3
    df_b_view["Kontribusi P1 (0.10×B)"] = (0.10 * df_b_view["blast_radius_B"]).round(4)
    df_b_view = df_b_view[["thr_id", "cve_id", "target_service", "|D_i| (Hilir)", "|S| (Total Layanan)", "|S| - 1", "blast_radius_B", "Kontribusi P1 (0.10×B)"]]
    st.dataframe(df_b_view, use_container_width=True, hide_index=True)

    st.markdown("---")
    _d_cnt = int(round(cve_row["blast_radius_B"] * 3))
    st.markdown(f"**Rekap Perhitungan Manual Akhir $B_{{{_thr_num}}}$ ({cve_row['thr_id']} — `{cve_row['cve_id']}` pada `{cve_row['target_service']}`):**")
    st.latex(
        rf"B_{{{_thr_num}}} = \frac{{|D_{{{_thr_num}}}|}}{{|S| - 1}} = \frac{{{_d_cnt}}}{{4 - 1}} = \frac{{{_d_cnt}}}{{3}} = \mathbf{{{cve_row['blast_radius_B']:.2f}}} \quad (\text{{Kontribusi ke }} P_1 = 0{{,}}10 \times {cve_row['blast_radius_B']:.2f} = {0.10*cve_row['blast_radius_B']:.4f})"
    )
    st.caption("📚 **Referensi Rumus:** Persamaan 3.5 Bab 3 Tesis; rasio keterjangkauan hilir (*Downstream Degree Centrality*) pada Graf Dependensi `D01..D04` & **NIST SP 800-160 Vol.2 Rev.1** (*Cascading Impact*).")

# ================= 6. C =================
with t_c:
    st.subheader("6️⃣ Evidence Confidence ($C$ — Bobot 5% & Syarat Gate $\\tau_c=0{,}55$)")
    st.latex(r"C_i = 0{,}30\,\text{Cov}_i + 0{,}30\,\text{Qual}_i + 0{,}20\,\text{Fresh}_i + 0{,}20\,\text{Cons}_i")
    st.info(
        f"**Kesimpulan:** Seluruh 100 CVE publik memiliki bukti resmi terverifikasi dari **NIST NVD + CISA KEV + FIRST EPSS** "
        f"sehingga menghasilkan **C_i = {cve_row['confidence_C']:.2f}** (lolos *Evidence Gate* τ_c ≥ 0.55) "
        f"dengan kontribusi ke $P_1$ sebesar **$0{{,}}05 \\times {cve_row['confidence_C']:.2f} = {0.05*cve_row['confidence_C']:.4f}$**."
    )
    st.code(f"{cve_row['thr_id']} ({cve_row['cve_id']}) -> C = 0.30(1.00) + 0.30(1.00) + 0.20(1.00) + 0.20(1.00) = {cve_row['confidence_C']:.2f} (Kontribusi ke P1 = 0.05 × {cve_row['confidence_C']:.2f} = {0.05*cve_row['confidence_C']:.4f})", language="text")

    st.markdown("**1. Tabel Ringkasan Bobot & Nilai Sub-Komponen $C_i$:**")
    c_table = pd.DataFrame([
        {"Komponen": "Coverage (Cov)", "Rumus Hitung": "Atribut Terisi / 5 (5/5)", "Bobot": "0.30", "Nilai": 1.00, "Kontribusi (Bobot×Nilai)": 0.30, "Sumber Verifikasi": "CVE ID, Vendor/Product, CVSS, EPSS, Target Service terisi lengkap"},
        {"Komponen": "Quality (Qual)", "Rumus Hitung": "Skor Otoritas Sumber Resmi", "Bobot": "0.30", "Nilai": 1.00, "Kontribusi (Bobot×Nilai)": 0.30, "Sumber Verifikasi": "Feed resmi NIST NVD, CISA KEV, & FIRST.org EPSS"},
        {"Komponen": "Freshness (Fresh)", "Rumus Hitung": "1 - (Delta_hari / T_max) = 1 - 0", "Bobot": "0.20", "Nilai": 1.00, "Kontribusi (Bobot×Nilai)": 0.20, "Sumber Verifikasi": "Snapshot feed EPSS & KEV mutakhir (2026-08-26)"},
        {"Komponen": "Consistency (Cons)", "Rumus Hitung": "1 - Konflik Lintas Sumber = 1 - 0", "Bobot": "0.20", "Nilai": 1.00, "Kontribusi (Bobot×Nilai)": 0.20, "Sumber Verifikasi": "Sinkron antara CVE ID, Stratum KEV/Non-KEV, dan EPSS"},
    ])
    st.table(c_table.set_index("Komponen"))

    st.markdown(f"**2. Tabel Hasil Evidence Confidence ($C_i$) Lengkap ({len(df_view)} Baris CVE):**")
    df_c_view = df_view[["thr_id", "cve_id", "stratum"]].copy()
    df_c_view["Cov (0.30)"] = 1.00
    df_c_view["Qual (0.30)"] = 1.00
    df_c_view["Fresh (0.20)"] = 1.00
    df_c_view["Cons (0.20)"] = 1.00
    df_c_view["C_i"] = df_view["confidence_C"].round(2)
    df_c_view["Kontribusi P1 (0.05×C)"] = (0.05 * df_view["confidence_C"]).round(4)
    df_c_view["Status Gate (C >= 0.55)"] = df_view["confidence_C"].apply(lambda c: "LOLOS" if c >= 0.55 else "HOLD")
    st.dataframe(df_c_view, use_container_width=True, hide_index=True)

    st.markdown("---")
    st.markdown("### 📘 Penjelasan & Perhitungan Manual Masing-Masing Variabel (`Cov`, `Qual`, `Fresh`, `Cons`)")
    st.markdown(
        """
        1. **Coverage ($\\text{Cov}_i$ — bobot `0.30`):**  
           Mengukur kelengkapan 5 atribut wajib (`cve_id`, `vendor/product`, `cvss_base_score`, `epss`, `target_service`).  
           - *Rumus:* $\\text{Cov}_i = \\frac{\\text{Atribut Terverifikasi}}{5}$  
           - *Hitungan Manual:* Karena ke-5 atribut lengkap pada seluruh 100 CVE ➔ **Cov_i = 5/5 = 1.00**.

        2. **Quality (Qual_i — bobot `0.30`):**  
           Mengukur kredibilitas/otoritas sumber bukti (Skala: Sumber Primer Resmi NVD/KEV/EPSS = `1.00`, Vendor Advisory = `0.85`, Sensor SIEM Tunggal = `0.65`, Rumor/OSINT = `0.40`).  
           - *Rumus:* $\\text{Qual}_i = \\text{Bobot Otoritas Sumber}$  
           - *Hitungan Manual:* Data berasal langsung dari repositori otoritatif resmi (**NIST NVD, CISA KEV, FIRST EPSS**) ➔ **Qual_i = 1.00**.

        3. **Freshness (Fresh_i — bobot `0.20`):**  
           Mengukur kesegaran **snapshot bukti/feed saat evaluasi** (bukan tahun terbit CVE). Meskipun sebuah CVE terbit tahun 2022 (seperti `CVE-2022-46169`), status KEV & skor EPSS-nya diperbarui hingga tanggal evaluasi (`2026-08-26`).  
           - *Rumus:* $\\text{Fresh}_i = \\max\\left(0,\\; 1 - \\frac{\\Delta t}{T_{\\max}}\\right)$, dengan $\\Delta t = t_{\\text{evaluasi}} - t_{\\text{update feed}}$.  
           - *Hitungan Manual:* Snapshot feed EPSS/KEV yang digunakan dirilis pada tanggal evaluasi `2026-08-26` (Δt = 0 hari) ➔ **Fresh_i = 1 - 0/T_max = 1.00**.

        4. **Consistency (Cons_i — bobot `0.20`):**  
           Mengukur keselarasan bukti antar sumber agar tidak ada kontradiksi (misalnya antara ID CVE, status KEV/Non-KEV, dan skor EPSS).  
           - *Rumus:* $\\text{Cons}_i = 1 - \\text{Tingkat Konflik Lintas Sumber}$  
           - *Hitungan Manual:* Tidak ditemukan konflik antar sumber (`Konflik = 0`) ➔ **Cons_i = 1 - 0 = 1.00**.

        """
    )
    _thr_num = cve_row["thr_id"].replace("THR-", "")
    st.markdown(f"**Rekap Perhitungan Manual Akhir $C_{{{_thr_num}}}$ ({cve_row['thr_id']} — `{cve_row['cve_id']}`):**")
    st.latex(
        rf"C_{{{_thr_num}}} = 0{{,}}30(1{{,}}00) + 0{{,}}30(1{{,}}00) + 0{{,}}20(1{{,}}00) + 0{{,}}20(1{{,}}00) = 0{{,}}30 + 0{{,}}30 + 0{{,}}20 + 0{{,}}20 = \mathbf{{{cve_row['confidence_C']:.2f}}}"
    )
    st.caption("📚 **Referensi Rumus:** Persamaan 3.3 Bab 3 Tesis; kerangka kualitas bukti multi-sumber (**NIST SP 800-150** *Guide to Cyber Threat Information Sharing* & **Wang & Strong, 1996** *Data Quality Dimensions*).")

# ================= 7. B1 VS CVE =================
with t_b1:
    st.subheader("7️⃣ Perbandingan Baseline B1 (CVSS Teknis) vs P_real pada Data CVE")
    st.latex(r"B1_i = S_i = \frac{\text{CVSS\_Base}_i}{10{,}0}")
    eval_baseline_vs_p1(df_view, "B1_score", "B1 — Technical Severity (CVSS)")
    st.markdown("---")
    st.markdown(f"**Rekap Perhitungan Manual Akhir $B1_{{{_thr_num}}}$ ({cve_row['thr_id']} — `{cve_row['cve_id']}`):**")
    st.latex(rf"B1_{{{_thr_num}}} = S_{{{_thr_num}}} = \frac{{{cve_row['cvss_base_score']}}}{{10{{,}}0}} = \mathbf{{{cve_row['B1_score']:.4f}}} \quad \text{{vs}} \quad P_{{\\text{{real}},{_thr_num}}} = \mathbf{{{cve_row['p1_score']:.4f}}}")
    st.caption("📚 **Referensi Rumus:** Tabel 3.5 Bab 3 Tesis (Baseline B1 *Technical Severity*); **FIRST CVSS v3.1 Specification** (https://www.first.org/cvss/v3.1/cvss-v31-specification_r1.pdf).")

# ================= 8. B2 VS CVE =================
with t_b2:
    st.subheader("8️⃣ Perbandingan Baseline B2 (Local Risk) vs P_real pada Data CVE (Persamaan 3.7)")
    st.latex(r"B2_i = 0{,}45\,S_i + 0{,}25\,E_i + 0{,}20\,L_i + 0{,}10\,A_i")

    st.markdown(f"**1. Tabel Asal Angka $S, E, L, A$ untuk `{cve_row['thr_id']}` (`{cve_row['cve_id']}` — `{cve_row['target_service']}`):**")
    _raw_epss_row = df_epss_raw[df_epss_raw["cve"] == cve_row["cve_id"]]
    _epss_src_note = (
        f"epss_scores-2026-08-26.csv (raw={float(_raw_epss_row['epss_raw_csv'].iloc[0]):.5f}, pct={float(_raw_epss_row['percentile_raw_csv'].iloc[0]):.5f})"
        if len(_raw_epss_row) > 0 else "Feed EPSS resmi (FIRST.org)"
    )
    b2_sela_tbl = pd.DataFrame([
        {"Variabel": "S (Technical Severity)", "Rumus Asal": f"CVSS_Base / 10 = {cve_row['cvss_base_score']} / 10", "Sumber Data": "NIST NVD (CVSS Base Score)", "Bobot": "0.45", "Nilai": round(float(cve_row["S"]), 4), "Bobot × Nilai": round(0.45 * float(cve_row["S"]), 4)},
        {"Variabel": "E (Exposure = F_svc)", "Rumus Asal": f"Skor jalur masuk graf ke {cve_row['target_service']}", "Sumber Data": "Graph Topologi Layanan (lihat Graph di bawah)", "Bobot": "0.25", "Nilai": round(float(cve_row["path_feasibility_F"]), 4), "Bobot × Nilai": round(0.25 * float(cve_row["path_feasibility_F"]), 4)},
        {"Variabel": "L (Exploit Likelihood)", "Rumus Asal": "Nilai probabilitas EPSS langsung", "Sumber Data": _epss_src_note, "Bobot": "0.20", "Nilai": round(float(cve_row["epss"]), 4), "Bobot × Nilai": round(0.20 * float(cve_row["epss"]), 4)},
        {"Variabel": "A (Local Asset = Q_svc)", "Rumus Asal": f"Skor kekritisan layanan {cve_row['target_service']}", "Sumber Data": "Tabel BIA (NIST SP 800-34 Rev.1)", "Bobot": "0.10", "Nilai": round(float(cve_row["criticality_Q"]), 4), "Bobot × Nilai": round(0.10 * float(cve_row["criticality_Q"]), 4)},
    ])
    st.table(b2_sela_tbl.set_index("Variabel"))

    st.markdown("**2. Tabel Acuan Layanan ($E = F_{\\text{svc}}$ & $A = Q_{\\text{svc}}$):**")
    b2_svc_tbl = (
        df_100.groupby(["attack_source_node", "target_service", "path_feasibility_F", "criticality_Q"])
        .size()
        .reset_index(name="Jumlah CVE")
        .rename(columns={
            "attack_source_node": "Node Sumber",
            "target_service": "Layanan Target",
            "path_feasibility_F": "E (= Path Feasibility F)",
            "criticality_Q": "A (= Criticality Q)",
        })
        .sort_values(["Node Sumber", "Layanan Target"])
        .reset_index(drop=True)
    )
    st.table(b2_svc_tbl.set_index(["Node Sumber", "Layanan Target"]))

    st.markdown(f"**3. Tabel Sumber $L_i$ (`EPSS` dari `epss_scores-2026-08-26.csv` — FIRST.org):**")
    _b2_epss = df_view[["thr_id", "cve_id", "epss", "epss_api_url", "nvd_url"]].merge(
        df_epss_raw, left_on="cve_id", right_on="cve", how="left"
    )
    st.dataframe(
        _b2_epss[["thr_id", "cve_id", "epss_raw_csv", "percentile_raw_csv", "epss", "epss_api_url", "nvd_url"]],
        use_container_width=True,
        hide_index=True,
        column_config={
            "epss_raw_csv": st.column_config.NumberColumn("EPSS (File Asli CSV)", format="%.5f"),
            "percentile_raw_csv": st.column_config.NumberColumn("Percentile (CSV)", format="%.5f"),
            "epss": st.column_config.NumberColumn("L (= EPSS)", format="%.4f"),
            "epss_api_url": st.column_config.LinkColumn("Cek EPSS", display_text="🔗 API EPSS"),
            "nvd_url": st.column_config.LinkColumn("Cek CVSS", display_text="🔗 NVD"),
        },
    )

    st.markdown(f"**4. Tabel Rincian Komponen Mentah & Skor $B2_i$ ({len(df_view)} Baris CVE):**")
    df_b2_detail = df_view[["thr_id", "cve_id", "target_service", "cvss_base_score", "S", "path_feasibility_F", "epss", "criticality_Q", "B2_score"]].copy()
    df_b2_detail = df_b2_detail.rename(columns={"cvss_base_score": "CVSS_Base", "path_feasibility_F": "E (=F)", "epss": "L (=EPSS)", "criticality_Q": "A (=Q)"})
    df_b2_detail["0.45×S"] = (0.45 * df_b2_detail["S"]).round(4)
    df_b2_detail["0.25×E"] = (0.25 * df_b2_detail["E (=F)"]).round(4)
    df_b2_detail["0.20×L"] = (0.20 * df_b2_detail["L (=EPSS)"]).round(4)
    df_b2_detail["0.10×A"] = (0.10 * df_b2_detail["A (=Q)"]).round(4)
    st.dataframe(df_b2_detail, use_container_width=True, hide_index=True)

    eval_baseline_vs_p1(df_view, "B2_score", "B2 — Local Risk Baseline")

    st.markdown("---")
    st.markdown(f"**Rekap Perhitungan Manual Akhir $B2_{{{_thr_num}}}$ ({cve_row['thr_id']} — `{cve_row['cve_id']}`):**")
    _b2_t1 = 0.45 * float(cve_row["S"])
    _b2_t2 = 0.25 * float(cve_row["path_feasibility_F"])
    _b2_t3 = 0.20 * float(cve_row["epss"])
    _b2_t4 = 0.10 * float(cve_row["criticality_Q"])
    st.latex(
        rf"B2_{{{_thr_num}}} = 0{{,}}45({cve_row['S']:.4f}) + 0{{,}}25({cve_row['path_feasibility_F']:.4f}) + 0{{,}}20({cve_row['epss']:.4f}) + 0{{,}}10({cve_row['criticality_Q']:.2f}) = {_b2_t1:.4f} + {_b2_t2:.4f} + {_b2_t3:.4f} + {_b2_t4:.4f} = \mathbf{{{cve_row['B2_score']:.4f}}} \quad \text{{vs}} \quad P_{{\\text{{real}},{_thr_num}}} = \mathbf{{{cve_row['p1_score']:.4f}}}"
    )

    st.markdown("---")
    st.markdown("### 📘 Penjelasan Asal Variabel $S, E, L, A$, Pembobotan, & Arsitektur Tier (`A` dan `E`)")
    st.markdown(
        """
        1. **$S_i$ (Technical Severity — bobot `0.45`):** Diambil dari `CVSS Base / 10` (NIST NVD). Bobotnya dibuat paling besar karena metode *Local Risk* konvensional sangat bertumpu pada keparahan teknis.
        2. **$E_i$ (Exposure — bobot `0.25`):** Diambil dari *Path Feasibility* $F_{\\text{svc}}$ topologi layanan target (seberapa terbuka jalur akses jaringan dari DMZ/Internet ke layanan).
        3. **$L_i$ (Exploit Likelihood — bobot `0.20`):** Diambil dari probabilitas eksploitasi dunia nyata $\\text{EPSS}_i$ (FIRST.org `epss_scores-2026-08-26.csv`).
        4. **$A_i$ (Local Asset Condition — bobot `0.10`):** Diambil dari kekritisan aset lokal $Q_{\\text{svc}}$ (tanpa *Mission Consequence* $M$ dan tanpa *Blast Radius* $B$ untuk mencegah *mission leakage*).
        5. **Referensi Pembobotan (`0.45, 0.25, 0.20, 0.10`):** Persamaan 3.7 (Bab 3 Tesis) — merupakan **formulasi baseline operasional peneliti** yang dikunci seragam di seluruh split, berlandaskan 4 faktor risiko standar **NIST SP 800-30 Rev.1** (*Severity, Exposure, Likelihood, Asset*).

        **Pembagian Tier BIA untuk `A` (`Q_svc` pada `CELL 8`) & Jalur Exposure `E` (`F` pada graf `CELL 8`):**
        - **Tier-1 BIA (`A = 0.95 – 1.00`):** `SVC-AUTH` (`A=1.00`) dan `SVC-PAY` (`A=0.95`).
        - **Tier-2 BIA (`A = 0.60 – 0.70`):** `SVC-DATA` (`A=0.70`) dan `SVC-SUPP` (`A=0.60`).
        - **Tier-3 BIA (`A = 0.45`):** `SVC-PORTAL` (`A=0.45`).
        - **Exposure `E (=F)`:** Dihitung otomatis via *max-product* pada graf berarah `E01..E20, D01..D04` (`0.5350` s.d. `0.8000`) sesuai `attack_source_node` (`N-INTERNET`, `N-VPN`, `N-INTERNAL`) dan `target_service`.
        """
    )
    draw_architecture_tiers_diagram(cve_row["target_service"], "b2_arch_tiers_bottom")
    st.caption("📚 **Referensi Rumus:** Persamaan 3.7 Bab 3 Tesis (Formulasi Baseline Operasional Peneliti *Local Risk*), berlandaskan **NIST SP 800-30 Rev.1**, **FIRST CVSS v3.1**, **FIRST EPSS**, & **NIST SP 800-34 Rev.1**.")

# ================= 9. B3 VS CVE =================
with t_b3:
    st.subheader("9️⃣ Perbandingan Baseline B3 (Pure Attack Graph) vs P_real pada Data CVE (Persamaan 3.8)")
    st.latex(r"B3_i = 0{,}50\,R_i + 0{,}30\,F_i + 0{,}20\,G_i")

    _d_b3 = int(round(float(cve_row["blast_radius_B"]) * 3))
    st.markdown(f"**1. Tabel Asal Angka $R, F, G$ untuk `{cve_row['thr_id']}` (`{cve_row['cve_id']}` — `{cve_row['target_service']}`):**")
    b3_rfg_tbl = pd.DataFrame([
        {"Variabel": "R (Reachability)", "Rumus Asal": f"EPSS × F = {cve_row['epss']:.4f} × {cve_row['path_feasibility_F']:.4f}", "Sumber Data": "FIRST.org EPSS × Graf CELL 8", "Bobot": "0.50", "Nilai": round(float(cve_row["R"]), 4), "Bobot × Nilai": round(0.50 * float(cve_row["R"]), 4)},
        {"Variabel": "F (Path Feasibility)", "Rumus Asal": f"Jalur max-product ke {cve_row['target_service']}", "Sumber Data": "Graf Topologi CELL 8 (E01..E20)", "Bobot": "0.30", "Nilai": round(float(cve_row["path_feasibility_F"]), 4), "Bobot × Nilai": round(0.30 * float(cve_row["path_feasibility_F"]), 4)},
        {"Variabel": "G (Graph Centrality = B)", "Rumus Asal": f"|D_i| / (|S|-1) = {_d_b3} / 3", "Sumber Data": "Graf Dependensi D01..D04", "Bobot": "0.20", "Nilai": round(float(cve_row["blast_radius_B"]), 4), "Bobot × Nilai": round(0.20 * float(cve_row["blast_radius_B"]), 4)},
    ])
    st.table(b3_rfg_tbl.set_index("Variabel"))

    st.markdown("**2. Tabel Acuan Layanan ($G = |D_i|/3$) + Graf Dependensi `D01..D04`:**")
    b3_svc_tbl = pd.DataFrame([
        {"Layanan Target": "SVC-AUTH", "Jumlah Hilir |D_i|": 3, "Layanan Hilir (D01..D04)": "SVC-PAY, SVC-DATA, SVC-PORTAL", "Rumus": "3 / 3", "G (= |D_i|/3)": 1.0000},
        {"Layanan Target": "SVC-PAY", "Jumlah Hilir |D_i|": 2, "Layanan Hilir (D01..D04)": "SVC-DATA, SVC-PORTAL", "Rumus": "2 / 3", "G (= |D_i|/3)": 0.6667},
        {"Layanan Target": "SVC-DATA", "Jumlah Hilir |D_i|": 1, "Layanan Hilir (D01..D04)": "SVC-PORTAL", "Rumus": "1 / 3", "G (= |D_i|/3)": 0.3333},
        {"Layanan Target": "SVC-SUPP", "Jumlah Hilir |D_i|": 0, "Layanan Hilir (D01..D04)": "- (Subnet komunikasi terisolasi)", "Rumus": "0 / 3", "G (= |D_i|/3)": 0.0000},
        {"Layanan Target": "SVC-PORTAL", "Jumlah Hilir |D_i|": 0, "Layanan Hilir (D01..D04)": "- (Leaf node / tanpa hilir)", "Rumus": "0 / 3", "G (= |D_i|/3)": 0.0000},
    ])
    st.table(b3_svc_tbl.set_index("Layanan Target"))
    draw_service_topology_graph(cve_row["target_service"], "b3_topo_graph", mode="full")

    st.markdown(f"**3. Tabel Sumber $R_i = \\text{{EPSS}}_i \\times F_{{\\text{{svc}}}}$ (`epss_scores-2026-08-26.csv` — FIRST.org):**")
    _b3_epss = df_view[["thr_id", "cve_id", "target_service", "epss", "path_feasibility_F", "R", "epss_api_url"]].merge(
        df_epss_raw, left_on="cve_id", right_on="cve", how="left"
    )
    st.dataframe(
        _b3_epss[["thr_id", "cve_id", "target_service", "epss_raw_csv", "epss", "path_feasibility_F", "R", "epss_api_url"]],
        use_container_width=True,
        hide_index=True,
        column_config={
            "epss_raw_csv": st.column_config.NumberColumn("EPSS (File Asli CSV)", format="%.5f"),
            "epss": st.column_config.NumberColumn("EPSS (Pakai)", format="%.4f"),
            "path_feasibility_F": st.column_config.NumberColumn("F", format="%.2f"),
            "R": st.column_config.NumberColumn("R (= EPSS×F)", format="%.4f"),
            "epss_api_url": st.column_config.LinkColumn("Cek EPSS", display_text="🔗 API EPSS"),
        },
    )

    st.markdown(f"**4. Tabel Rincian Komponen Mentah & Skor $B3_i$ ({len(df_view)} Baris CVE):**")
    df_b3_detail = df_view[["thr_id", "cve_id", "target_service", "R", "path_feasibility_F", "blast_radius_B", "B3_score"]].copy()
    df_b3_detail = df_b3_detail.rename(columns={"path_feasibility_F": "F", "blast_radius_B": "G (=B)"})
    df_b3_detail["0.50×R"] = (0.50 * df_b3_detail["R"]).round(4)
    df_b3_detail["0.30×F"] = (0.30 * df_b3_detail["F"]).round(4)
    df_b3_detail["0.20×G"] = (0.20 * df_b3_detail["G (=B)"]).round(4)
    st.dataframe(df_b3_detail, use_container_width=True, hide_index=True)

    eval_baseline_vs_p1(df_view, "B3_score", "B3 — Pure Attack Graph")

    st.markdown("---")
    st.markdown(f"**Rekap Perhitungan Manual Akhir $B3_{{{_thr_num}}}$ ({cve_row['thr_id']} — `{cve_row['cve_id']}`):**")
    _b3_t1 = 0.50 * float(cve_row["R"])
    _b3_t2 = 0.30 * float(cve_row["path_feasibility_F"])
    _b3_t3 = 0.20 * float(cve_row["blast_radius_B"])
    st.latex(
        rf"B3_{{{_thr_num}}} = 0{{,}}50({cve_row['R']:.4f}) + 0{{,}}30({cve_row['path_feasibility_F']:.4f}) + 0{{,}}20({cve_row['blast_radius_B']:.2f}) = {_b3_t1:.4f} + {_b3_t2:.4f} + {_b3_t3:.4f} = \mathbf{{{cve_row['B3_score']:.4f}}} \quad \text{{vs}} \quad P_{{\\text{{real}},{_thr_num}}} = \mathbf{{{cve_row['p1_score']:.4f}}}"
    )
    st.markdown("---")
    st.markdown("### 📘 Penjelasan Asal Variabel $R, F, G$ & Dasar Pembobotan `B3`")
    st.markdown(
        """
        1. **$R_i$ (Reachability — bobot `0.50`):** Hasil kali $\\text{EPSS}_i$ (FIRST.org) $\\times F_{\\text{svc}}$.
        2. **$F_i$ (Path Feasibility — bobot `0.30`):** Keterbukaan jalur masuk jaringan ke layanan target (`0.5350` s.d. `0.8000` dari graf `CELL 8`).
        3. **$G_i$ (Graph Centrality — bobot `0.20`):** Rasio layanan hilir terdampak $B_i = |D_i| / (|S|-1)$ dari rantai dependensi `D01..D04` (`|S|-1 = 3`) pada graph (tanpa *Mission Consequence* $M_i$).
        4. **Referensi Pembobotan (`0.50, 0.30, 0.20`):** Persamaan 3.8 (Bab 3 Tesis) — **formulasi baseline operasional peneliti** untuk menguji pendekatan *Pure Attack Graph* tanpa konteks misi bisnis $M$.
        """
    )
    st.caption("📚 **Referensi Rumus:** Persamaan 3.8 Bab 3 Tesis (Formulasi Baseline Operasional Peneliti *Pure Attack Graph*), berlandaskan **FIRST EPSS** & graf ketergantungan layanan **D01..D04**.")

# ================= 10. KTB (KENDALL) =================
with t_ktb:
    st.subheader("🔟 Bedah Perhitungan Kendall's Tau-b ($\\tau_b$)")
    st.latex(r"\tau_b = \frac{C - D}{\sqrt{(C + D + T_x)(C + D + T_y)}}")

    st.markdown("**1. Tabel Perbandingan Kendall's Tau-b Seluruh Model terhadap Acuan Referensi ($P_{\\text{ref}}$):**")
    _ktb_cmp = []
    for _mname, _mcol in [("B1 (CVSS-Only)", "B1_score"), ("B2 (Local Risk)", "B2_score"), ("B3 (Attack Graph)", "B3_score"), ("P_real (MATR-BIBC CVE)", "p1_score")]:
        _kres = kendalltau(df_view["reference_score"], df_view[_mcol], variant="b")
        _ktb_cmp.append({"Model": _mname, "Kendall Tau-b": round(float(_kres.statistic), 4), "p-value": f"{_kres.pvalue:.2e}"})
    st.table(pd.DataFrame(_ktb_cmp).set_index("Model"))

    tau_val = float(kendalltau(df_view["reference_score"], df_view["p1_score"], variant="b").statistic)
    sorted_p1 = df_view.sort_values("p1_score", ascending=False).reset_index(drop=True)
    pair_rows = []
    tot_c, tot_d, tot_tx, tot_ty = 0, 0, 0, 0
    for idx_i in range(len(sorted_p1)):
        ci, di = 0, 0
        for idx_j in range(idx_i + 1, len(sorted_p1)):
            s_p1_i, s_p1_j = sorted_p1.loc[idx_i, "p1_score"], sorted_p1.loc[idx_j, "p1_score"]
            s_rf_i, s_rf_j = sorted_p1.loc[idx_i, "reference_score"], sorted_p1.loc[idx_j, "reference_score"]
            if s_p1_i == s_p1_j and s_rf_i != s_rf_j:
                tot_tx += 1
            elif s_rf_i == s_rf_j and s_p1_i != s_p1_j:
                tot_ty += 1
            elif s_p1_i != s_p1_j and s_rf_i != s_rf_j:
                if (s_p1_i - s_p1_j) * (s_rf_i - s_rf_j) > 0:
                    ci += 1
                else:
                    di += 1
        tot_c += ci
        tot_d += di
        pair_rows.append({
            "THR ID": sorted_p1.loc[idx_i, "thr_id"],
            "Rank P1": idx_i + 1,
            "CVE ID": sorted_p1.loc[idx_i, "cve_id"],
            "Layanan": sorted_p1.loc[idx_i, "target_service"],
            "Skor P1": round(sorted_p1.loc[idx_i, "p1_score"], 4),
            "Skor Ref": round(sorted_p1.loc[idx_i, "reference_score"], 4),
            "Rank Ref": int(sorted_p1.loc[idx_i, "Rank_Ref"]),
            "Konkordan (C_i)": ci,
            "Diskordan (D_i)": di,
        })
    st.markdown(f"**2. Tabel Pasangan Konkordan ($C_i$) & Diskordan ($D_i$) P_real ({len(df_view)} Baris CVE):**")
    st.dataframe(pd.DataFrame(pair_rows), use_container_width=True, hide_index=True, height=340)

    _denom_ktb = math.sqrt((tot_c + tot_d + tot_tx) * (tot_c + tot_d + tot_ty)) if (tot_c + tot_d + tot_tx) > 0 else 1.0
    st.markdown("**Rekap Perhitungan Manual Akhir $\\tau_b$ (P_real):**")
    st.latex(
        rf"\tau_b = \frac{{{tot_c} - {tot_d}}}{{\sqrt{{({tot_c} + {tot_d} + {tot_tx})({tot_c} + {tot_d} + {tot_ty})}}}} = \frac{{{tot_c - tot_d}}}{{{_denom_ktb:.2f}}} = \mathbf{{{tau_val:.4f}}}"
    )
    st.markdown("---")
    st.markdown("### 📘 Penjelasan Kendall's Tau-b ($\\tau_b$)")
    st.markdown(
        """
        - **Konkordan ($C$):** Jumlah pasangan CVE yang urutannya **searah** antara Model $P_1$ dan Acuan Referensi ($P_{\\text{ref}}$).
        - **Diskordan ($D$):** Jumlah pasangan CVE yang urutannya **terbalik** antara Model $P_1$ dan Acuan Referensi.
        - **Koreksi *Ties* ($T_x, T_y$):** Pasangan dengan skor yang sama persis (seri), misalnya pada `Rank_Ref = 1` (`0.98`). Tau-b wajib dipakai agar peringkat seri tidak menghukum skor korelasi.
        - **Apa itu `p-value` dan menegaskan apa?** `p-value` adalah uji signifikansi statistik (patokan `< 0.05`) yang menegaskan bahwa keunggulan korelasi ranking Model $P_1$ adalah **nyata dan bukan kebetulan acak** — berbeda dengan `B1` (*CVSS-Only*) yang `p-value > 0.05` (tidak signifikan / mirip tebakan acak).
        """
    )
    st.caption("📚 **Referensi Rumus:** **Kendall, M. G. (1945 / 1970)**, *Rank Correlation Methods* (Tau-b dengan koreksi *ties*); implementasi resmi `scipy.stats.kendalltau(..., variant='b')`.")

# ================= 11. SRHO (SPEARMAN) =================
with t_srho:
    st.subheader("1️⃣1️⃣ Bedah Perhitungan Spearman's Rank Correlation ($\\rho$)")
    st.latex(r"\rho = \frac{\sum_{i=1}^{n} (R_{x,i} - \bar{R}_x)(R_{y,i} - \bar{R}_y)}{\sqrt{\sum_{i=1}^{n} (R_{x,i} - \bar{R}_x)^2 \sum_{i=1}^{n} (R_{y,i} - \bar{R}_y)^2}}")

    st.markdown("**1. Tabel Perbandingan Spearman's Rho Seluruh Model terhadap Acuan Referensi ($P_{\\text{ref}}$):**")
    _rho_cmp = []
    for _mname, _mcol in [("B1 (CVSS-Only)", "B1_score"), ("B2 (Local Risk)", "B2_score"), ("B3 (Attack Graph)", "B3_score"), ("P_real (MATR-BIBC CVE)", "p1_score")]:
        _rres = spearmanr(df_view["reference_score"], df_view[_mcol])
        _rho_cmp.append({"Model": _mname, "Spearman Rho": round(float(_rres.statistic), 4), "p-value": f"{_rres.pvalue:.2e}"})
    st.table(pd.DataFrame(_rho_cmp).set_index("Model"))

    rho_val = float(spearmanr(df_view["reference_score"], df_view["p1_score"]).statistic)
    sp_df = sorted_p1[["thr_id", "cve_id", "target_service", "p1_score", "reference_score"]].copy()
    sp_df["R_x (Avg Rank P1)"] = sp_df["p1_score"].rank(ascending=False, method="average").round(2)
    sp_df["R_y (Avg Rank Ref)"] = sp_df["reference_score"].rank(ascending=False, method="average").round(2)
    _rx_bar = float(sp_df["R_x (Avg Rank P1)"].mean())
    _ry_bar = float(sp_df["R_y (Avg Rank Ref)"].mean())
    sp_df["dx (R_x - R̄_x)"] = (sp_df["R_x (Avg Rank P1)"] - _rx_bar).round(2)
    sp_df["dy (R_y - R̄_y)"] = (sp_df["R_y (Avg Rank Ref)"] - _ry_bar).round(2)
    sp_df["dx × dy"] = (sp_df["dx (R_x - R̄_x)"] * sp_df["dy (R_y - R̄_y)"]).round(2)
    sp_df["dx^2"] = (sp_df["dx (R_x - R̄_x)"] ** 2).round(2)
    sp_df["dy^2"] = (sp_df["dy (R_y - R̄_y)"] ** 2).round(2)
    st.markdown(f"**2. Tabel Detail Average Rank & Komponen Korelasi P_real ({len(sp_df)} Baris CVE):**")
    st.dataframe(sp_df, use_container_width=True, hide_index=True, height=340)

    _r0 = sp_df.iloc[0]
    st.caption(
        f"ℹ️ **Keterangan Kolom Tabel (dengan $n={len(sp_df)}$, rata-rata peringkat $\\bar{{R}}_x = \\bar{{R}}_y = \\frac{{1+{len(sp_df)}}}{{2}} = {_rx_bar:.2f}$):** "
        f"`R_x` = peringkat rata-rata `p1_score` | `R_y` = peringkat rata-rata `reference_score` | "
        f"`dx = R_x - R̄_x` (contoh baris ke-1 `{_r0['thr_id']}`: `{_r0['R_x (Avg Rank P1)']:.2f} - {_rx_bar:.2f} = {_r0['dx (R_x - R̄_x)']:.2f}`) | "
        f"`dy = R_y - R̄_y` (`{_r0['R_y (Avg Rank Ref)']:.2f} - {_ry_bar:.2f} = {_r0['dy (R_y - R̄_y)']:.2f}`)."
    )

    _sum_dxdy = float(sp_df["dx × dy"].sum())
    _sum_dx2 = float(sp_df["dx^2"].sum())
    _sum_dy2 = float(sp_df["dy^2"].sum())
    _denom_sp = math.sqrt(_sum_dx2 * _sum_dy2) if (_sum_dx2 > 0 and _sum_dy2 > 0) else 1.0
    _rho_manual = _sum_dxdy / _denom_sp
    st.markdown("**Rekap Perhitungan Manual Akhir $\\rho$ (P_real — Cocok 100% dengan Tabel):**")
    st.latex(
        rf"\bar{{R}}_x = {_rx_bar:.2f},\quad \bar{{R}}_y = {_ry_bar:.2f},\quad \sum (dx \cdot dy) = {_sum_dxdy:.2f},\quad \sum dx^2 = {_sum_dx2:.2f},\quad \sum dy^2 = {_sum_dy2:.2f}"
    )
    st.latex(
        rf"\rho = \frac{{{_sum_dxdy:.2f}}}{{\sqrt{{{_sum_dx2:.2f} \times {_sum_dy2:.2f}}}}} = \frac{{{_sum_dxdy:.2f}}}{{{_denom_sp:.2f}}} = \mathbf{{{_rho_manual:.4f}}} \quad (\text{{Resmi}} = \mathbf{{{rho_val:.4f}}})"
    )
    st.markdown("---")
    st.markdown("### 📘 Penjelasan Arti Spearman's Rho ($\\rho$), `p-value`, & Koreksi Nilai Kembar (*Ties*)")
    st.markdown(
        """
        - **Apa arti Spearman's Rho ($\\rho$)? Apakah menentukan jumlah error?**  
          **Bukan** mengukur jumlah error (seperti RMSE), melainkan mengukur **seberapa mirip/searah urutan peringkat model dibanding Acuan Referensi** pada rentang **`-1.00` s.d. `+1.00`**:
          - **`+1.00`:** Urutan prioritas model 100% identik dengan Acuan Referensi (makin mendekati `1`, makin bagus).
          - **`0.00`:** Urutan peringkat acak (tidak nyambung dengan Acuan Referensi).
          - **`-1.00`:** Urutan peringkat terbalik total.
          Pada gambar tabel Anda: `B1` hanya `0.1059` (hampir acak), sedangkan `P_real` mencapai **`0.8460`** (sangat selaras).
        - **Apa arti `p-value` di dalam tabel?**  
          `p-value` adalah uji signifikansi statistik untuk memastikan korelasi tersebut **nyata dan bukan kebetulan** (patokan standar ilmiah: **`p-value < 0.05`** = signifikan):
          - `4.21e-01` = 0.421 > 0.05 ➔ **`B1` tidak signifikan** (tidak terbukti selaras).
          - `7.90e-03` (0.0079), `7.36e-05` (0.0000736), dan `1.75e-17` (≪ 0.05) ➔ **`P_real` sangat signifikan secara statistik**.
        - **Kenapa memakai *Average Rank* (`R_x, R_y`)?**  
          Karena pada data terdapat nilai yang kembar/seri (misal `0.98` muncul 3 kali di posisi 1, 2, 3, sehingga ketiganya diberi peringkat rata-rata `(1+2+3)/3 = 2.0`), lalu dihitung korelasi Pearson pada peringkat rata-rata tersebut agar hasilnya eksak.
        """
    )
    st.caption("📚 **Referensi Rumus:** **Spearman, C. (1904)**, *\"The proof and measurement of association between two things\"*, *American Journal of Psychology* (korelasi Pearson pada *average rank* untuk data bertie); implementasi resmi `scipy.stats.spearmanr`.")

# ================= 12. @5 (nDCG@5) =================
with t_ndcg:
    st.subheader("1️⃣2️⃣ Bedah Perhitungan nDCG@5 (Top-5 Ranking Quality)")
    st.latex(r"\text{DCG}@5 = \sum_{i=1}^{5} \frac{2^{\text{rel}_i} - 1}{\log_2(i + 1)}, \qquad \text{nDCG}@5 = \frac{\text{DCG}@5}{\text{IDCG}@5}")

    st.markdown("**1. Tabel Perbandingan nDCG@5 Seluruh Model terhadap Acuan Referensi ($P_{\\text{ref}}$):**")
    _ndcg_cmp = []
    for _mname, _mcol in [("B1 (CVSS-Only)", "B1_score"), ("B2 (Local Risk)", "B2_score"), ("B3 (Attack Graph)", "B3_score"), ("P_real (MATR-BIBC CVE)", "p1_score")]:
        _ndcg_cmp.append({"Model": _mname, "nDCG@5": round(compute_ndcg_at_5(df_view["reference_score"], df_view[_mcol]), 4)})
    st.table(pd.DataFrame(_ndcg_cmp).set_index("Model"))

    k = min(5, len(df_view))
    pred_top = df_view.sort_values("p1_score", ascending=False).head(k).reset_index(drop=True)
    ideal_top = df_view.sort_values("reference_score", ascending=False).head(k).reset_index(drop=True)
    dcg_rows, idcg_rows, dcg_sum, idcg_sum = [], [], 0.0, 0.0
    dcg_fracs, idcg_fracs, dcg_terms, idcg_terms = [], [], [], []
    for pos in range(1, k + 1):
        disc = math.log2(pos + 1)
        rp = float(pred_top.loc[pos - 1, "reference_score"])
        ri = float(ideal_top.loc[pos - 1, "reference_score"])
        gp = 2.0 ** rp - 1.0
        gi = 2.0 ** ri - 1.0
        cp = gp / disc
        ci_v = gi / disc
        dcg_sum += cp
        idcg_sum += ci_v
        dcg_fracs.append(rf"\frac{{{gp:.4f}}}{{{disc:.4f}}}")
        idcg_fracs.append(rf"\frac{{{gi:.4f}}}{{{disc:.4f}}}")
        dcg_terms.append(f"{cp:.4f}")
        idcg_terms.append(f"{ci_v:.4f}")
        dcg_rows.append({
            "Posisi (i)": pos,
            "CVE Pilihan P_real": f"{pred_top.loc[pos - 1, 'thr_id']} ({pred_top.loc[pos - 1, 'cve_id']})",
            "Skor P_real": round(float(pred_top.loc[pos - 1, "p1_score"]), 4),
            "Rel_i (= P_ref)": rp,
            "Gain (2^Rel - 1)": round(gp, 4),
            "Diskon log2(i+1)": round(disc, 4),
            "DCG_i (Gain / Diskon)": round(cp, 4),
        })
        idcg_rows.append({
            "Posisi (i)": pos,
            "CVE Ideal (P_ref)": f"{ideal_top.loc[pos - 1, 'thr_id']} ({ideal_top.loc[pos - 1, 'cve_id']})",
            "Rel_Ideal (= P_ref)": ri,
            "Gain Ideal (2^Rel - 1)": round(gi, 4),
            "Diskon log2(i+1)": round(disc, 4),
            "IDCG_i (Gain / Diskon)": round(ci_v, 4),
        })
    ndcg_val = dcg_sum / idcg_sum if idcg_sum > 0 else 0.0
    st.markdown("**2A. Hitungan `DCG@5` (Berdasarkan 5 Besar Pilihan `P_real`):**")
    st.dataframe(pd.DataFrame(dcg_rows), use_container_width=True, hide_index=True)

    st.markdown("**2B. Hitungan `IDCG@5` (Berdasarkan 5 Besar Ideal / Kunci Jawaban `P_ref`):**")
    st.dataframe(pd.DataFrame(idcg_rows), use_container_width=True, hide_index=True)

    st.markdown("**Rekap Perhitungan Manual Akhir nDCG@5 (`P_real`):**")
    st.latex(
        rf"\text{{DCG}}@5 = {' + '.join(dcg_fracs)} = {' + '.join(dcg_terms)} = \mathbf{{{dcg_sum:.4f}}}"
    )
    st.latex(
        rf"\text{{IDCG}}@5 = {' + '.join(idcg_fracs)} = {' + '.join(idcg_terms)} = \mathbf{{{idcg_sum:.4f}}}"
    )
    st.latex(
        rf"\text{{nDCG}}@5 = \frac{{\text{{DCG}}@5}}{{\text{{IDCG}}@5}} = \frac{{{dcg_sum:.4f}}}{{{idcg_sum:.4f}}} = \mathbf{{{ndcg_val:.4f}}}"
    )
    st.markdown("---")
    st.markdown("### 📘 Penjelasan Cara Baca & Arti nDCG@5")
    st.markdown(
        f"""
        - **Apa itu `Rel_i`?** Nilai kepentingan asli (`reference_score` / $P_{{\\text{{ref}}}}$) dari CVE yang ditempatkan di posisi ke-$i$.
        - **Kenapa ada pembagi `log2(i + 1)`?** Supaya posisi paling atas (Posisi `1` pembaginya `1.00`, Posisi `2` pembaginya `1.585`, ..., Posisi `5` pembaginya `2.585`) bernilai lebih penting daripada posisi bawah.
        - **Apa bedanya `DCG@5` dan `IDCG@5`?** `DCG@5` adalah skor 5 besar versi **model kita (`P_real`)**, sedangkan `IDCG@5` adalah skor 5 besar **terbaik yang mungkin dicapai** (*Ideal*, diurutkan langsung dari `P_ref`).
        - **Hasil:** $\\text{{nDCG}}@5 = \\mathbf{{{ndcg_val:.4f}}}$ artinya kualitas Top-5 pilihan `P_real` mencapai **{ndcg_val*100:.2f}%** dari kondisi Top-5 ideal.
        """
    )
    st.caption("📚 **Referensi Rumus:** **Järvelin, K., & Kekäläinen, J. (2002)**, *\"Cumulated gain-based evaluation of IR techniques\"*, *ACM TOIS* 20(4):422–446; varian eksponensial $(2^{\\text{rel}_i}-1)/\\log_2(i+1)$ oleh **Burges et al. (2005)** (*ICML*) & **Manning, Raghavan, & Schütze (2008)** (*Introduction to Information Retrieval*).")

# ================= 13. MACRO F1 =================
with t_f1:
    st.subheader("1️⃣3️⃣ Confusion Matrix & Macro-F1 Decision Gate")
    st.latex(r"\text{Precision}_k = \frac{TP_k}{TP_k + FP_k}, \quad \text{Recall}_k = \frac{TP_k}{TP_k + FN_k}, \quad F1_k = \frac{2 \cdot P_k \cdot R_k}{P_k + R_k}, \quad \text{Macro-F1} = \frac{1}{|K|}\sum_{k \in K} F1_k")

    def _gate_from_score_base(val: float) -> str:
        if val >= 0.65:
            return "PRIORITIZE"
        if val >= 0.42:
            return "VALIDATE_FURTHER"
        if val >= 0.40:
            return "MONITOR"
        return "DEFER"

    st.markdown("**1. Tabel Perbandingan Macro-F1 & Accuracy Seluruh Model (4 Kelas Decision Gate):**")
    _f1_cmp_rows = []
    for _mname, _preds in [
        ("B1 (CVSS-Only)", df_view["B1_score"].apply(_gate_from_score_base).tolist()),
        ("B2 (Local Risk)", df_view["B2_score"].apply(_gate_from_score_base).tolist()),
        ("B3 (Attack Graph)", df_view["B3_score"].apply(_gate_from_score_base).tolist()),
        ("P_real (MATR-BIBC CVE)", df_view["p1_decision"].tolist()),
    ]:
        _, _, _mf1, _acc = _calc_f1_summary(df_view["reference_decision"].tolist(), _preds)
        _f1_cmp_rows.append({"Model": _mname, "Accuracy": f"{_acc*100:.2f}%", "Macro-F1": round(_mf1, 4)})
    st.table(pd.DataFrame(_f1_cmp_rows).set_index("Model"))

    cm, f1_rows, macro_f1, acc = _calc_f1_summary(df_view["reference_decision"].tolist(), df_view["p1_decision"].tolist())
    st.markdown("**2. Confusion Matrix P_real (`GT` Baris vs `Prediksi P_real` Kolom):**")
    cm_df = pd.DataFrame(cm).T
    cm_df.index.name = "GT \\ Pred"
    st.table(cm_df)

    st.markdown("**3. Tabel Rincian Perhitungan TP, FP, FN, Precision, Recall, & F1 per Kelas (P_real):**")
    st.table(pd.DataFrame(f1_rows).set_index("Kelas"))

    st.markdown(f"**4. Tabel Pencocokan Keputusan Per Baris CVE ({len(df_view)} Baris):**")
    _f1_cve_tbl = df_view[["thr_id", "cve_id", "p1_score", "p1_decision", "reference_score", "reference_decision"]].copy()
    _f1_cve_tbl["Status"] = _f1_cve_tbl.apply(lambda r: "✅ Cocok" if r["p1_decision"] == r["reference_decision"] else "❌ Beda", axis=1)
    st.dataframe(_f1_cve_tbl, use_container_width=True, hide_index=True, height=300)

    _f1_terms = " + ".join(f"{r['F1']:.4f}" for r in f1_rows)
    st.markdown("**Rekap Perhitungan Manual Akhir Macro-F1 (P_real):**")
    st.latex(
        rf"\text{{Macro-F1}} = \frac{{{_f1_terms}}}{{4}} = \mathbf{{{macro_f1:.4f}}} \qquad (\text{{Accuracy}} = {acc*100:.2f}\%)"
    )
    st.markdown("---")
    st.markdown("### 📘 Penjelasan Confusion Matrix & Macro-F1")
    st.markdown(
        """
        - **Mengapa memakai Macro-F1, bukan Accuracy saja?** Pada data keamanan siber, jumlah kelas `PRIORITIZE`, `VALIDATE_FURTHER`, `MONITOR`, dan `DEFER` sering tidak seimbang. **Macro-F1** memberi bobot rata-rata yang setara untuk ke-4 kelas keputusan tanpa bias ke kelas mayoritas.
        - **Catatan:** Pada evaluasi eksternal 100 CVE, threshold gate `P1` (`0.65 / 0.42 / 0.40`) dan acuan `Ref` (`0.72 / 0.55 / 0.35`) menghasilkan perbedaan batas kategori keras meskipun urutan peringkat (*Kendall Tau-b* & *nDCG@5*) sangat selaras.
        """
    )
    st.caption("📚 **Referensi Rumus:** **Sokolova, M., & Lapalme, G. (2009)**, *\"A systematic analysis of performance measures for classification tasks\"*, *Information Processing & Management* 45(4):427–437 (definisi baku *Macro-averaged F1-Score*).")

# ================= 14. SB (SUMBER DATA) =================
with t_sb:
    st.subheader("1️⃣4️⃣ Sumber Data Resmi Validasi Eksternal 100 CVE (Open-Access)")
    src_ext = pd.DataFrame([
        {"Sumber Data": "CISA KEV Catalog", "Peran": "50 CVE aktif dieksploitasi (CISA_KEV)", "Portal": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "Feed/API": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"},
        {"Sumber Data": "FIRST.org EPSS", "Peran": "Probabilitas eksploitasi EPSS & 50 CVE High-EPSS Non-KEV", "Portal": "https://www.first.org/epss/", "Feed/API": "https://api.first.org/data/v1/epss"},
        {"Sumber Data": "NIST NVD", "Peran": "Skor CVSS v3.1 Base Score (S)", "Portal": "https://nvd.nist.gov/vuln/search", "Feed/API": "https://nvd.nist.gov/developers/vulnerabilities"},
        {"Sumber Data": "MITRE CVE List V5", "Peran": "ID CVE, vendor, & produk terdampak", "Portal": "https://www.cve.org/", "Feed/API": "https://github.com/CVEProject/cvelistV5"},
    ])
    st.dataframe(
        src_ext,
        use_container_width=True,
        hide_index=True,
        column_config={
            "Portal": st.column_config.LinkColumn("Portal Resmi"),
            "Feed/API": st.column_config.LinkColumn("Feed / API"),
        },
    )

    st.markdown("---")
    st.markdown("### ⚖️ Desain Strata 100 CVE Resmi (`20260819T074327Z`): `50 CISA_KEV` vs `50 HIGH_EPSS_NON_KEV`")
    _sb_rows = []
    for _st_name, _grp in df_100.groupby("stratum"):
        _sb_rows.append({
            "Strata (Total = 100 CVE)": _st_name,
            "Jumlah": int(len(_grp)),
            "EPSS Min": f"{_grp['epss'].min():.5f}",
            "EPSS Median": f"{_grp['epss'].median():.5f}",
            "EPSS Rata-rata": f"{_grp['epss'].mean():.4f}",
            "EPSS Maks": f"{_grp['epss'].max():.5f}",
            "Rentang CVSS": f"{_grp['cvss_base_score'].min():.1f} – {_grp['cvss_base_score'].max():.1f} (med {_grp['cvss_base_score'].median():.2f})",
        })
    st.dataframe(pd.DataFrame(_sb_rows), use_container_width=True, hide_index=True)

    _kev_g = df_100[df_100["kev"] == 1]["epss"]
    _non_g = df_100[df_100["kev"] == 0]["epss"]
    st.info(
        "📌 **Dasar Pemilihan `50 CISA_KEV` + `50 HIGH_EPSS_NON_KEV` & Makna \"Ber-EPSS Tinggi\" (Read-Only, Dihitung Langsung dari CSV Resmi `20260819T074327Z`):**\n"
        "1. **Dasar Metodologis (*Stratified Sampling* & *Anti-Cherry-Picking*):**\n"
        "   - **50 `CISA_KEV`** (`kev = 1`) diseleksi berdasarkan katalog resmi CISA KEV — mewakili kerentanan yang **sudah terkonfirmasi nyata dieksploitasi** di lapangan (ancaman faktual/reaktif).\n"
        "   - **50 `HIGH_EPSS_NON_KEV`** (`kev = 0`) diseleksi dari CVE **di luar KEV** yang sengaja disaring agar memiliki **peluang eksploitasi tinggi** (ancaman proaktif, bukan CVE acak berisiko rendah).\n"
        "   - Seluruh seleksi murni memakai metadata publik (tanpa melihat skor $P_1$ maupun misi) dengan *tie-break* deterministik SHA-256 (`SEED|CVE_ID`), serta terbagi rata 50:50 di setiap split (`20 CAL = 10+10`, `60 TEST = 30+30`, `20 TRANSFER = 10+10`).\n"
        "2. **Kenapa `CISA_KEV` juga memiliki nilai EPSS?**\n"
        "   - FIRST.org menghitung skor EPSS untuk **seluruh CVE di dunia setiap hari**, termasuk yang masuk CISA KEV. Karena status KEV menjadi sinyal kuat di model EPSS, kelompok `CISA_KEV` pada data resmi ini memiliki median EPSS **`"
        f"{_kev_g.median():.4f}`** (`{_kev_g.median()*100:.1f}%`) dan rata-rata **`{_kev_g.mean():.4f}`**.\n"
        "3. **Apa maksud \"ber-EPSS tinggi\" pada `HIGH_EPSS_NON_KEV`?**\n"
        "   - Pada populasi seluruh CVE di dunia di feed resmi FIRST.org, mayoritas CVE memiliki probabilitas eksploitasi sangat kecil (median global ~`0,0069` / `0,69%`, batas Top-10% dunia ~`0,0411` / `4,1%`).\n"
        "   - Pada data resmi `20260819T074327Z` ini, kelompok `HIGH_EPSS_NON_KEV` memiliki EPSS minimum **`"
        f"{_non_g.min():.4f}`** (`{_non_g.min()*100:.1f}%`), median **`{_non_g.median():.4f}`** (`{_non_g.median()*100:.1f}%`), dan rata-rata **`{_non_g.mean():.4f}`** (`{_non_g.mean()*100:.1f}%`) — hampir sejajar dengan median `CISA_KEV` (**`{_kev_g.median()*100:.1f}%`**) dan jauh di atas rata-rata CVE global. Dengan demikian pengujian benar-benar menantang dan adil."
    )

    st.markdown("---")
    st.markdown("### 📌 Asal-Usul Pasti Masing-Masing Variabel (`build_full_100_cve_table.py`)")
    st.markdown(
        """
        | Variabel | Asal Data | Penjelasan Detail (dari `build_full_100_cve_table.py`) |
        | :--- | :--- | :--- |
        | **$S$** *(Technical Severity)* | **Data Publik Eksternal (NVD/CVSS)** | Diambil dari `cvss_base_score / 10`. |
        | **$R$** *(Reachability)* | **Gabungan Data Publik (EPSS) × Topologi Layanan ($F$)** | Rumus: $R_i^{(\\text{real})} = \\text{EPSS}_i \\times F_{\\text{svc}}$. Nilai **EPSS** diambil langsung dari feed **FIRST.org EPSS** (`epss_scores-2026-08-26.csv`), sedangkan $F_{\\text{svc}}$ (*path feasibility*) diambil dari kelayakan jalur topologi layanan target (dihitung via *max-product* graf `CELL 8`: `0.5350` s.d. `0.8000` sesuai node sumber & layanan target). |
        | **$M$** *(Mission Consequence)* | **Profil BIA Layanan Target (Konteks Bisnis)** | Rumus: $M_i = 0{,}60\\,Q_{\\text{svc}} + 0{,}40\\,D_{\\text{svc}}$. Nilai kekritisan ($Q$) dan kekuatan dependensi ($D$) melekat pada layanan tempat CVE tersebut muncul (acuan BIA / [NIST SP 800-34 Rev.1](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-34r1.pdf)). |
        | **$B$** *(Blast Radius)* | **Topologi Dependensi Hilir Layanan** | Dihitung dari rasio jumlah layanan hilir yang ikut terdampak jika layanan target tumbang (`SVC-AUTH = 3/3 = 1.0000`, `SVC-PAY = 2/3 = 0.6667`, `SVC-DATA = 1/3 = 0.3333`, `SVC-SUPP = 0.0000`, `SVC-PORTAL = 0.0000`). |
        | **$C$** *(Evidence Confidence)* | **Status Verifikasi Katalog Publik** | Ditetapkan `1.0000` pada seluruh 100 CVE karena seluruh entri bersumber dari katalog publik terverifikasi (CISA KEV & FIRST EPSS), sehingga otomatis memenuhi syarat gate τ_c ≥ 0.55. |
        """
    )

    st.info(
        "**Kesimpulan Metodologis (Hybrid External Validation: 35% Ancaman Publik + 65% Konteks Bisnis):**\n"
        "- **35% Bobot P₁ ($0{,}10\\,S + 0{,}25\\,R$):** Merepresentasikan *real-world threat intelligence* yang diambil dari katalog publik nyata (CISA KEV, FIRST EPSS, NVD CVSS).\n"
        "- **65% Bobot P₁ ($0{,}50\\,M + 0{,}10\\,B + 0{,}05\\,C$):** Merepresentasikan konteks misi bisnis, topologi dependensi layanan, dan keyakinan bukti internal organisasi uji (`SVC-AUTH` s.d. `SVC-PORTAL`).\n"
        "- Katalog CVE publik memang tidak memiliki nilai $M$, $B$, dan $F$ karena sifatnya *vendor-neutral*; pemetaan 100 CVE nyata ke 6 layanan topologi uji membuktikan integrasi 35% ancaman dunia nyata dengan 65% konteks bisnis."
    )

# ================= 15. KESIMPULAN =================
with t_kes:
    st.subheader("1️⃣5️⃣ Kesimpulan & Penjelasan Angka Metrik 1 per 1 (Sesuai Bab 4.6 Tesis)")
    st.success(
        "Data aktif di simulator ini adalah **100 baris CVE resmi dari run Google Colab `20260819T074327Z`** "
        "(20 CALIBRATION + 60 TEST + 20 TRANSFER). Seluruh angka di bawah ini dihitung langsung dari data baris demi baris."
    )

    _tau_b1 = float(kendalltau(df_view["reference_score"], df_view["S"], variant="b").statistic)
    _rho_b1 = float(spearmanr(df_view["reference_score"], df_view["S"]).statistic)
    _ndcg_b1 = compute_ndcg_at_5(df_view["reference_score"], df_view["S"])

    _tau_p1 = float(kendalltau(df_view["reference_score"], df_view["p1_score"], variant="b").statistic)
    _rho_p1 = float(spearmanr(df_view["reference_score"], df_view["p1_score"]).statistic)
    _ndcg_p1 = compute_ndcg_at_5(df_view["reference_score"], df_view["p1_score"])

    _cp1, _dp1, _txp1, _typ1 = _kendall_pair_counts(df_view["reference_score"], df_view["p1_score"])
    _match_cnt = int((df_view["p1_decision"] == df_view["reference_decision"]).sum())
    _acc_val = _match_cnt / len(df_view) if len(df_view) > 0 else 0.0
    _, _f1_r, _mf1_val, _ = _calc_f1_summary(df_view["reference_decision"].tolist(), df_view["p1_decision"].tolist())

    _hm_sub = df_view[df_view["asset_semantic_confidence"].isin(["HIGH", "MEDIUM"])]
    _tau_hm = float(kendalltau(_hm_sub["reference_score"], _hm_sub["p1_score"], variant="b").statistic) if len(_hm_sub) >= 3 else 0.0
    _rho_hm = float(spearmanr(_hm_sub["reference_score"], _hm_sub["p1_score"]).statistic) if len(_hm_sub) >= 3 else 0.0

    _kes_tbl = pd.DataFrame([
        {"Metrik": "Kendall Tau-b (P1 vs Ref)", "Nilai pada Filter Aktif": f"{_tau_p1:.4f} ({_tau_p1:.6f})", "Asal & Rumus Hitung": f"(C - D) / sqrt((C+D+Tx)(C+D+Ty)) = ({_cp1} - {_dp1}) / sqrt(({_cp1+_dp1+_txp1})×({_cp1+_dp1+_typ1}))"},
        {"Metrik": "Kendall Tau-b (B1 CVSS vs Ref)", "Nilai pada Filter Aktif": f"{_tau_b1:.4f} ({_tau_b1:.6f})", "Asal & Rumus Hitung": "Baseline technical severity S = CVSS / 10"},
        {"Metrik": "Spearman Rho (P1 vs Ref)", "Nilai pada Filter Aktif": f"{_rho_p1:.4f} ({_rho_p1:.6f})", "Asal & Rumus Hitung": f"Korelasi rank Spearman (n = {len(df_view)}, B1 CVSS = {_rho_b1:.4f})"},
        {"Metrik": "nDCG@5 (P1 vs Ref)", "Nilai pada Filter Aktif": f"{_ndcg_p1:.4f} ({_ndcg_p1:.6f})", "Asal & Rumus Hitung": f"Kualitas Top-5 prioritas (B1 CVSS = {_ndcg_b1:.4f})"},
        {"Metrik": "Decision Gate Accuracy", "Nilai pada Filter Aktif": f"{_acc_val*100:.2f}% ({_match_cnt}/{len(df_view)})", "Asal & Rumus Hitung": f"Jumlah kasus dengan p1_decision == reference_decision dibagi {len(df_view)}"},
        {"Metrik": "Decision Gate Macro-F1", "Nilai pada Filter Aktif": f"{_mf1_val:.4f} ({_mf1_val:.6f})", "Asal & Rumus Hitung": "Rata-rata F1 ke-4 kelas: (" + " + ".join(f"{r['F1']:.4f}" for r in _f1_r) + ") / 4"},
        {"Metrik": f"Sensitivitas HIGH+MEDIUM (n={len(_hm_sub)})", "Nilai pada Filter Aktif": f"Tau-b={_tau_hm:.4f} | Rho={_rho_hm:.4f}", "Asal & Rumus Hitung": "Evaluasi ulang ranking setelah mengeluarkan kasus mapping confidence LOW"},
    ])
    st.table(_kes_tbl.set_index("Metrik"))
