/* Tiny C forward pass for the supervised CAN IDS MLP (used by nn_eval.py --ckernel).
 *
 * Same maths as the numpy fast path: the first layer takes the dense part of the window
 * (13 features x W frames) plus one weight-row lookup per frame for the one-hot ID; the
 * input normalisation is already folded into those weights by nn_eval.py.
 *
 * Build on the BBB:   gcc -O3 -mcpu=cortex-a8 -mfpu=neon -mfloat-abi=hard -ffast-math -shared -fPIC -o mlp_kernel.so mlp_kernel.c -lm
 * Build on x86:       gcc -O3 -march=native -ffast-math -shared -fPIC -o mlp_kernel.so mlp_kernel.c -lm
 */
#define MAXL 8
#define MAXH 256

static int nd, nlayers;                 /* dense input length, number of layers */
static int sz[MAXL + 1];                /* sz[0] = hidden after layer 0, ..., sz[nlayers-1] = 1 */
static const float *Wd, *Wf, *bf;       /* layer 0: dense rows (nd x sz0), lookup rows, bias */
static const float *Wr[MAXL], *br[MAXL];/* layers 1..nlayers-1 */

int mlp_init(int dense_len, int n_layers, const int *sizes,
             const float *wd, const float *wf, const float *b0,
             const float **ws, const float **bs)
{
    int i;
    if (n_layers > MAXL) return -1;
    nd = dense_len; nlayers = n_layers;
    for (i = 0; i < n_layers; i++) { sz[i] = sizes[i]; if (sz[i] > MAXH) return -2; }
    Wd = wd; Wf = wf; bf = b0;
    for (i = 1; i < n_layers; i++) { Wr[i] = ws[i - 1]; br[i] = bs[i - 1]; }
    return 0;
}

float mlp_logit(const float *d, const int *rows, int nr)
{
    float a[MAXH], b[MAXH];
    int i, j, k, l, h = sz[0];
    for (j = 0; j < h; j++) a[j] = bf[j];
    for (i = 0; i < nd; i++) {
        float x = d[i];
        const float *w = Wd + i * h;
        if (x != 0.0f)
            for (j = 0; j < h; j++) a[j] += x * w[j];
    }
    for (k = 0; k < nr; k++) {
        const float *w = Wf + rows[k] * h;
        for (j = 0; j < h; j++) a[j] += w[j];
    }
    for (l = 1; l < nlayers; l++) {
        int in = sz[l - 1], out = sz[l];
        for (j = 0; j < in; j++) if (a[j] < 0.0f) a[j] = 0.0f;
        for (j = 0; j < out; j++) b[j] = br[l][j];
        for (i = 0; i < in; i++) {
            float x = a[i];
            const float *w = Wr[l] + i * out;
            if (x != 0.0f)
                for (j = 0; j < out; j++) b[j] += x * w[j];
        }
        for (j = 0; j < out; j++) a[j] = b[j];
    }
    return a[0];
}

/* ------------------------------------------------------------------------------------------
 * Full per-frame pipeline in C (nn_eval.py --cfull): feature extraction + window + MLP.
 * Mirrors features.py exactly for standard 11-bit IDs. Extended (29-bit) IDs are treated as
 * unknown IDs without per-ID history (they do not occur in the Car-Hacking data).
 * ------------------------------------------------------------------------------------------ */
#include <math.h>
#include <string.h>

#define NID 2048
#define MAXW 16
#define NF 13

static int K, W, F;                       /* known IDs, window, features per frame (13+K+1) */
static int idx_of[NID];                   /* -1 = unknown */
static double med_of[NID];
static double last_ts[NID];
static unsigned char last_d[NID][8];
static int last_n[NID];                   /* -1 = never seen */
static double prev_any;
static int have_prev_any;
static float ring_d[MAXW][NF];
static int ring_j[MAXW];                  /* one-hot position in the frame (13..13+K), -1 = padding */
static int ring_pos;

int feat_init(int k, const int *ids, const double *med, int w)
{
    int i;
    if (w > MAXW) return -1;
    K = k; W = w; F = NF + K + 1;
    for (i = 0; i < NID; i++) { idx_of[i] = -1; med_of[i] = 0.0; last_n[i] = -1; }
    for (i = 0; i < K; i++)
        if (ids[i] >= 0 && ids[i] < NID) { idx_of[ids[i]] = i; med_of[ids[i]] = med[i]; }
    have_prev_any = 0;
    memset(ring_d, 0, sizeof(ring_d));
    for (i = 0; i < MAXW; i++) ring_j[i] = -1;
    ring_pos = 0;
    return 0;
}

static int popc(unsigned v) { int c = 0; while (v) { c += v & 1; v >>= 1; } return c; }

float ids_step(double ts, int cid, const unsigned char *data, int n)
{
    float *f = ring_d[ring_pos];
    int std = (cid >= 0 && cid < NID), i, k, nr = 0;
    double med = std ? med_of[cid] : 0.0;
    float d[MAXW * NF];
    int rows[MAXW];
    memset(f, 0, NF * sizeof(float));
    if (!std || last_n[cid] < 0 || med <= 0.0) {
        f[1] = 1.0f;
    } else {
        double r = (ts - last_ts[cid]) / med;
        if (r < 1.0 / 64) r = 1.0 / 64; else if (r > 64.0) r = 64.0;
        f[0] = (float)(log(r) / log(2.0) / 6.0);
    }
    if (have_prev_any) {
        double g = ts - prev_any;
        if (g < 1e-6) g = 1e-6; else if (g > 1.0) g = 1.0;
        f[2] = (float)((log10(g) + 6.0) / 6.0);
    }
    prev_any = ts; have_prev_any = 1;
    if (n > 8) n = 8;
    f[3] = n / 8.0f;
    for (i = 0; i < n; i++) f[4 + i] = data[i] / 255.0f;
    if (std && last_n[cid] >= 0) {
        int m = last_n[cid] < n ? last_n[cid] : n;
        int diff = 8 * (last_n[cid] > n ? last_n[cid] - n : n - last_n[cid]);
        for (i = 0; i < m; i++) diff += popc(last_d[cid][i] ^ data[i]);
        f[12] = diff / 64.0f > 1.0f ? 1.0f : diff / 64.0f;
    }
    if (std) { last_ts[cid] = ts; memcpy(last_d[cid], data, n); last_n[cid] = n; }
    ring_j[ring_pos] = NF + ((std && idx_of[cid] >= 0) ? idx_of[cid] : K);
    /* assemble window oldest -> newest */
    for (k = 0; k < W; k++) {
        int p = (ring_pos + 1 + k) % W;
        memcpy(d + k * NF, ring_d[p], NF * sizeof(float));
        if (ring_j[p] >= 0) rows[nr++] = k * F + ring_j[p];
    }
    ring_pos = (ring_pos + 1) % W;
    return mlp_logit(d, rows, nr);
}
