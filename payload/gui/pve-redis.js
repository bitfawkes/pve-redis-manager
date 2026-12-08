/* pve-redis.js — Redis Manager NATIVO nella WebUI Proxmox VE (v4.2).
 *
 * Scheda "Redis" nel pannello Datacenter con navigazione ExtJS e stile PVE.
 * L'API del manager passa attraverso pveproxy su /api2/json/redis (stessa
 * origine, autenticazione e permessi nativi di PVE: nessuna porta esposta).
 */
console.info('pve-redis: estensione UI nativa caricata (v4.2)');

// ---------------------------------------------------------------------------
// Utility
// ---------------------------------------------------------------------------
Ext.define('PVE.redis.Utils', {
    singleton: true,

    // Dialog di conferma con bottoni LOCALIZZATI.
    // Ext.Msg.confirm() usa le etichette inglesi "Yes"/"No": il resto
    // della WebGUI usa Ext.Msg.show con buttonText esplicito (pattern
    // verificato in pvemanagerlib.js). Il callback riceve 'yes'/'no',
    // quindi la logica dei chiamanti non cambia.
    confirm: function(title, msg, callback) {
        Ext.Msg.show({
            title: title,
            message: msg,
            icon: Ext.Msg.QUESTION,
            buttons: Ext.Msg.YESNO,
            buttonText: { yes: gettext('Si'), no: gettext('No') },
            fn: function(btn) {
                if (callback) { callback(btn); }
            },
        });
        // Ext.Msg e' un singleton: i bottoni delle chiamate precedenti
        // restano nel DOM. Si nascondono per avere solo Si/No.
        var win = Ext.Msg.getDialog();
        if (win) {
            win.query('button').forEach(function(b) {
                if (b.text !== gettext('Si') && b.text !== gettext('No')) {
                    b.hide();
                }
            });
        }
    },

    // Delegato al formatter NATIVO PVE: stessa unita' (IEC), stessa
    // formattazione, stessa localizzazione del resto della WebGUI.
    // La vecchia implementazione locale produceva output leggermente
    // diverso (es. "1024.0 KiB" invece di "1.00 MiB" ai confini).
    fmtBytes: function(v) {
        if (v === null || v === undefined || v === '' || isNaN(v)) {
            return '-';
        }
        return Proxmox.Utils.format_size(Number(v));
    },

    fmtNum: function(v) {
        if (v === null || v === undefined || isNaN(v)) { return '-'; }
        var n = Number(v);
        if (n >= 1e6) { return (n / 1e6).toFixed(2) + ' M'; }
        if (n >= 1e3) { return (n / 1e3).toFixed(1) + ' k'; }
        return String(Math.round(n));
    },

    statusMeta: function(st) {
        // palette semantica del tema PVE dark: verde #6fcf6f, warning
        // #ffae0b, critico #ce3c3c, neutro #bfbfbf (misurata dal tema)
        var map = {
            'active': { text: gettext('attivo'), cls: 'prm-ok' },
            'inactive': { text: gettext('arrestato'), cls: 'prm-off' },
            'activating': { text: gettext('in avvio'), cls: 'prm-warn' },
            'deactivating': { text: gettext('in arresto'), cls: 'prm-warn' },
            'failed': { text: gettext('errore'), cls: 'prm-err' },
            'unknown': { text: gettext('sconosciuto'), cls: 'prm-off' },
        };
        return map[st] || { text: st || '-', cls: 'prm-off' };
    },

    statusRenderer: function(v) {
        var m = PVE.redis.Utils.statusMeta(v);
        return '<span class="' + m.cls + '">\u25CF</span> ' +
            Ext.htmlEncode(m.text);
    },

    arr: function(v) {
        if (!v || (Array.isArray(v) && !v.length)) { return '-'; }
        if (typeof v === 'string') { return v; }
        return v.join(', ');
    },

    parseJSONField: function(text, fallback) {
        if (text === undefined || text === null || text === '') { return fallback; }
        try { return JSON.parse(text); } catch (e) { return fallback; }
    },

    changeStatusRenderer: function(v) {
        var map = {
            'staged': { text: gettext('in staging'), cls: 'prm-warn' },
            'applied': { text: gettext('applicata'), cls: 'prm-ok' },
            'failed': { text: gettext('fallita'), cls: 'prm-err' },
            'rolled_back': { text: gettext('ripristinata'), cls: 'prm-off' },
        };
        var m = map[v] || { text: v, cls: 'prm-off' };
        return '<span class="' + m.cls + '">\u25CF</span> ' +
            Ext.htmlEncode(m.text);
    },

    // Stato firewall PVE (fail-closed): configured / enforced / blocked
    firewallMeta: function(v) {
        var map = {
            'configured': { text: gettext('CONFIGURED'), cls: 'prm-warn' },
            'enforced': { text: gettext('ENFORCED'), cls: 'prm-ok' },
            'blocked': { text: gettext('BLOCKED'), cls: 'prm-err' },
            'info': { text: gettext('N/D'), cls: 'prm-off' },
        };
        return map[v] || { text: v || '-', cls: 'prm-off' };
    },

    firewallRenderer: function(v) {
        var m = PVE.redis.Utils.firewallMeta(v);
        return '<span class="' + m.cls + '"><b>' + m.text + '</b></span>';
    },

    // Badge compatto: verde solo quando la connessione e realmente protetta
    secureRenderer: function(rec) {
        if (!rec) { return '-'; }
        if (rec.enforced === true && rec.secure === true) {
            return '<span class="prm-ok">\u2714 ' +
                gettext('protetta') + '</span>';
        }
        return '<span class="prm-err">\u26D4 ' +
            gettext('NON protetta') + '</span>';
    },

    // Fail-closed: uno stato assente/incompleto non e' mai "sicuro"
    isSecure: function(fw) {
        return !!(fw && fw.enforced === true && fw.secure === true);
    },

    // Stato firewall validabile: evita di mostrare valori parziali
    normalizeFirewall: function(fw) {
        if (!fw || typeof fw !== 'object') {
            return { firewall_status: 'blocked', secure: false,
                     enforced: false, configured: false,
                     reason: gettext('stato firewall non disponibile'),
                     checked_at: '' };
        }
        var st = fw.firewall_status;
        if (st !== 'enforced' && st !== 'configured' && st !== 'blocked') {
            fw = Ext.apply({}, fw, {
                firewall_status: 'blocked',
                secure: false,
                enforced: false,
                reason: fw.reason || gettext('stato firewall non riconosciuto'),
            });
        }
        if (fw.firewall_status !== 'enforced') {
            fw = Ext.apply({}, fw, { secure: false, enforced: false });
        }
        return fw;
    },
});

// ---------------------------------------------------------------------------
// Client API del Redis Manager attraverso pveproxy (stessa origine, auth PVE)
// ---------------------------------------------------------------------------
Ext.define('PVE.redis.API', {
    singleton: true,

    constructor: function() {
        this.base = '/api2/json/redis';
        this.bus = new Ext.util.Observable();
    },

    request: function(method, path, body) {
        var me = this;
        var headers = { 'Content-Type': 'application/json' };
        if (method !== 'GET') {
            // CSRF di PVE richiesto da pveproxy per le mutazioni
            headers.CSRFPreventionToken = Proxmox.CSRFPreventionToken || '';
        }
        return fetch(me.base + path, {
            method: method,
            headers: headers,
            credentials: 'same-origin',
            body: body === undefined ? undefined : JSON.stringify(body),
        }).then(function(r) {
            return r.json().catch(function() { return {}; }).then(function(d) {
                if (!r.ok || d.data === undefined) {
                    var msg = d.message || d.error || d.detail ||
                        gettext('errore') + ' ' + r.status;
                    if (d.errors && typeof d.errors === 'object') {
                        msg = JSON.stringify(d.errors);
                    }
                    throw new Error(msg);
                }
                return d.data;
            });
        });
    },

    q: function(p) { return this.request('GET', p); },
    post: function(p, b) { return this.request('POST', p, b || {}); },
    put: function(p, b) { return this.request('PUT', p, b || {}); },
    del: function(p) { return this.request('DELETE', p); },
});

// ---------------------------------------------------------------------------
// Grafico metriche: canvas custom che replica fedelmente lo stile dei chart
// RRD del Sommario PVE (Proxmox.widget.RRDChart): area riempita sotto la
// linea, griglia chiara, assi con etichette SI e tempo, colori del tema.
//
// NOTA: Ext.chart è evitato di proposito: AbstractChart.getRefItems() di
// ExtJS 7 espone assi/serie come oggetti grezzi senza getItemId, rompendo
// qualunque ComponentQuery profonda di PVE (es. updateVersionInfo).
// ---------------------------------------------------------------------------
Ext.define('PVE.redis.SparkChart', {
    extend: 'Ext.Component',
    alias: 'widget.prmChartPanel',

    // Una o più serie, come i fields di proxmoxRRDChart:
    // [{ field, color, title, scale }]. Senza series: serie singola legacy.
    series: null,
    metric: 'cpu',          // legacy: campo della serie singola
    valueScale: 1,          // legacy: scala (mem -> MiB)
    chartTitle: '',
    color: '#94ae0a',
    unit: '',               // 'percent' -> '%', altrimenti testo libero
    powerOfTwo: false,
    points: [],             // righe complete: {ts, dlabel, tlabel, values:{}}
    view: [],               // vista corrente (sottoinsieme zoomato)
    timeframe: 'day',

    initComponent: function() {
        var me = this;
        me.callParent();
        if (!me.series || !me.series.length) {
            me.series = [{ field: me.metric || 'cpu',
                           color: me.color || '#94ae0a',
                           title: me.chartTitle,
                           scale: me.valueScale || 1 }];
        }
        me.series.forEach(function(s) { s.scale = s.scale || 1; });
        me._zoom = { start: 0, end: -1 };
    },

    _rgba: function(hex, a) {
        var n = parseInt(hex.replace('#', ''), 16);
        var r = (n >> 16) & 255, g = (n >> 8) & 255, b = n & 255;
        return 'rgba(' + r + ',' + g + ',' + b + ',' + a + ')';
    },

    _convertToUnits: function(value, powerOfTwo) {
        // identico a convertToUnits di Proxmox.widget.RRDChart
        var units = ['', 'k', 'M', 'G', 'T'];
        var base = powerOfTwo ? 1024 : 1000;
        var si = 0;
        while (value >= base && si < units.length - 1) {
            value = value / base;
            si++;
        }
        value = Math.round(value * 100) / 100;
        return (String(value) + ' ' + units[si] + (si && powerOfTwo ? 'i' : ''))
            .trim();
    },

    _niceTicks: function(max, plotH, powerOfTwo) {
        // Replica fedele di snapEnds + preferredStep dell'asse numerico Ext:
        // estStepSize = range / estStepCount (≈ altezza/24 come in Ext),
        // passo "nice" 1/2/5 (o binario per powerOfTwo), max = passo*ceil.
        if (!(max > 0)) { max = 1; }
        var estCount = Math.max(4, Math.floor(plotH / 24));
        var est = max / estCount;
        var step, inc;
        if (powerOfTwo) {
            var bo = Math.floor(Math.log(est) / Math.LN2);
            var bscale = Math.pow(2, bo);
            var be = est / bscale;
            step = be < 2 ? 2 : 4;
            inc = step * bscale;
        } else {
            var o = Math.floor(Math.log(est) * Math.LOG10E);
            var scale = Math.pow(10, o);
            var e = est / scale;
            step = e < 2 ? 2 : e < 5 ? 5 : 10;
            inc = step * scale;
        }
        var diff = Math.floor(max / inc);
        var to = inc * (diff + 1);
        var ticks = [];
        for (var v = 0; v <= to + inc * 0.001; v += inc) {
            ticks.push(Math.round(v * 1e6) / 1e6);
        }
        return { ticks: ticks, max: to };
    },

    _niceTicksRange: function(min, max, plotH, powerOfTwo) {
        // come _niceTicks ma su un intervallo [min, max] (zoom verticale)
        var range = max - min;
        if (!(range > 0)) { range = 1; }
        var estCount = Math.max(4, Math.floor(plotH / 24));
        var est = range / estCount;
        var step, inc;
        if (powerOfTwo) {
            var bo = Math.floor(Math.log(est) / Math.LN2);
            var bscale = Math.pow(2, bo);
            var be = est / bscale;
            step = be < 2 ? 2 : 4;
            inc = step * bscale;
        } else {
            var o = Math.floor(Math.log(est) * Math.LOG10E);
            var scale = Math.pow(10, o);
            var e = est / scale;
            step = e < 2 ? 2 : e < 5 ? 5 : 10;
            inc = step * scale;
        }
        var first = Math.floor(min / inc) * inc;
        var ticks = [];
        for (var v = first; v <= max + inc * 0.001; v += inc) {
            ticks.push(Math.round(v * 1e6) / 1e6);
        }
        return ticks;
    },

    // ---- zoom (equivalente all'interazione crosszoom di RRDChart) ----
    setUndoTool: function(tool) {
        var me = this;
        if (tool) { me.undoTool = tool; }
        me._syncUndo();
    },

    isZoomed: function() {
        var me = this;
        return me._zoom.end >= 0 &&
            (me._zoom.start > 0 ||
             me._zoom.end < me.points.length - 1 ||
             me._zoom.ymin !== null || me._zoom.ymax !== null);
    },

    _syncUndo: function() {
        var me = this;
        if (me.undoTool) { me.undoTool.setDisabled(!me.isZoomed()); }
    },

    resetZoom: function() {
        var me = this;
        me._zoom = { start: 0, end: -1, ymin: null, ymax: null };
        me._applyView();
        me._syncUndo();
    },

    setZoom: function(a, b, vmin, vmax) {
        var me = this;
        if (b - a < 1 || me.points.length < 3) { return; }
        me._zoom = {
            start: Math.max(0, a),
            end: Math.min(me.points.length - 1, b),
            ymin: (vmin === null || vmin === undefined) ? null : vmin,
            ymax: (vmax === null || vmax === undefined) ? null : vmax,
        };
        me._applyView();
        me._syncUndo();
    },

    _applyView: function() {
        var me = this;
        me.view = me._zoom.end >= 0
            ? me.points.slice(me._zoom.start, me._zoom.end + 1)
            : me.points;
        me.draw();
    },

    lastValue: function(field) {
        var me = this;
        if (!me.points.length) { return null; }
        var v = me.points[me.points.length - 1].values[field];
        return v === undefined ? null : v;
    },

    afterRender: function() {
        var me = this;
        me.callParent(arguments);
        var el = me.getEl();
        me.canvas = document.createElement('canvas');
        me.canvas.style.cssText = 'width:100%;height:100%;display:block;';
        el.dom.appendChild(me.canvas);
        me.ctx = me.canvas.getContext('2d');
        el.setStyle('position', 'relative');
        // tooltip flottante (stesso formato di onSeriesTooltipRender di PVE)
        me.tip = document.createElement('div');
        // Classi ExtJS invece di colori inline: seguono il tema attivo
        // (chiaro/scuro) come i tooltip nativi, che il vecchio
        // background:#333 rendeva illeggibile in tema chiaro.
        // `x-tip` + `x-tip-bd` sono le classi reali del tema ExtJS
        // (verificate in theme-crisp-all_1.css e theme-proxmox-dark.css).
        me.tip.className = 'x-tip x-tip-bd x-tip-bd-inner';
        me.tip.style.cssText = 'position:absolute;display:none;z-index:20;' +
            'padding:4px 8px;font-size:11px;pointer-events:none;' +
            'white-space:nowrap;border-radius:2px;';
        el.dom.appendChild(me.tip);
        // drag = zoom (crosszoom), hover = tooltip
        me.el.on('mousedown', me._onMouseDown, me);
        me.el.on('mousemove', me._onMouseMove, me);
        me.el.on('mouseup', me._onMouseUp, me);
        me.el.on('mouseleave', me._onMouseLeave, me);
        me.on('destroy', function() {
            try {
                me.el.un('mousedown', me._onMouseDown, me);
                me.el.un('mousemove', me._onMouseMove, me);
                me.el.un('mouseup', me._onMouseUp, me);
                me.el.un('mouseleave', me._onMouseLeave, me);
            } catch (e) { /* el già distrutto */ }
        });
        me.draw();
    },

    onResize: function() {
        var me = this;
        me.callParent(arguments);
        var el = me.getEl();
        if (!me.canvas || !el) { return; }
        var w = Math.max(el.getWidth(true), 40);
        var h = Math.max(el.getHeight(true), 30);
        var dpr = window.devicePixelRatio || 1;
        me.canvas.width = Math.round(w * dpr);
        me.canvas.height = Math.round(h * dpr);
        me.canvas.style.width = w + 'px';
        me.canvas.style.height = h + 'px';
        me.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        me.draw();
    },

    // ---- interazioni mouse ----
    _evtXY: function(e) {
        var me = this;
        var r = me.canvas.getBoundingClientRect();
        return { x: e.getX() - r.left, y: e.getY() - r.top };
    },

    _plotFrac: function(px) {
        var me = this;
        var w = Math.max(me.getEl().getWidth(true), 40);
        var padLeft = 52, padRight = 33;
        var plotW = w - padLeft - padRight;
        return Math.max(0, Math.min(1, (px - padLeft) / plotW));
    },

    _xToIndex: function(px) {
        var me = this;
        if (me.view.length <= 1) { return 0; }
        return Math.round(me._plotFrac(px) * (me.view.length - 1));
    },

    _yToValue: function(y) {
        // conversione pixel Y -> valore, con l'asse della vista CORRENTE
        var me = this;
        var el = me.getEl();
        var h = Math.max(el.getHeight(true), 30);
        var plotH = Math.max(1, h - 6 - 54);
        var r = me._lastY || { min: 0, max: 1 };
        var v = r.max - (y - 6) / plotH * (r.max - r.min);
        return Math.max(r.min, Math.min(r.max, v));
    },

    _onMouseDown: function(e) {
        var me = this;
        if (!me.view.length) { return; }
        var p = me._evtXY(e);
        me._drag = { x0: p.x, y0: p.y, x1: null, y1: null };
    },

    _onMouseMove: function(e) {
        var me = this;
        if (!me.view.length) { return; }
        var p = me._evtXY(e);
        if (me._drag) {
            me._drag.x1 = p.x;
            me._drag.y1 = p.y;
            me.draw();
            return;
        }
        var idx = me._xToIndex(p.x);
        var row = me.view[idx];
        if (!row) { return; }
        var suffix = me.unit === 'percent' ? '%' : '';
        var html = [];
        me.series.forEach(function(s) {
            var v = row.values[s.field];
            var txt = v === undefined ? gettext('N/D') :
                me._convertToUnits(v, me.powerOfTwo) + suffix;
            html.push('<span style="color:' + s.color + '">\u25CF</span> ' +
                Ext.htmlEncode(s.title || s.field) + ': ' + txt);
        });
        html.push(Ext.htmlEncode(row.dlabel + ' ' + row.tlabel));
        me.tip.innerHTML = html.join('<br/>');
        me.tip.style.display = 'block';
        var tw = me.tip.offsetWidth;
        var r = me.canvas.getBoundingClientRect();
        me.tip.style.left =
            Math.min(Math.max(0, p.x + 14), r.width - tw - 6) + 'px';
        me.tip.style.top = Math.max(0, p.y - 14) + 'px';
    },

    _onMouseUp: function(e) {
        var me = this;
        if (!me._drag) { return; }
        var p = me._evtXY(e);
        var x0 = me._drag.x0, y0 = me._drag.y0;
        var x1 = p.x, y1 = p.y;
        me._drag = null;
        me.draw();
        if (Math.abs(x1 - x0) > 8 || Math.abs(y1 - y0) > 8) {
            var a = me._xToIndex(Math.min(x0, x1));
            var b = me._xToIndex(Math.max(x0, x1));
            // zoom verticale SOLO se il rettangolo ha una reale altezza
            var vmin = null, vmax = null;
            if (Math.abs(y1 - y0) >= 5 && me._lastY) {
                var vTop = me._yToValue(Math.min(y0, y1));
                var vBot = me._yToValue(Math.max(y0, y1));
                if (vTop - vBot > (me._lastY.max - me._lastY.min) * 0.02) {
                    vmin = vBot;
                    vmax = vTop;
                }
            }
            me.setZoom(a, b, vmin, vmax);
        }
    },

    _onMouseLeave: function() {
        var me = this;
        me.tip.style.display = 'none';
        if (me._drag) { me._drag = null; me.draw(); }
    },

    loadSeries: function(name, timeframe) {
        var me = this;
        me.timeframe = timeframe || 'day';
        if (!name) {
            me.points = []; me.view = []; me.draw();
            return Promise.resolve();
        }
        return PVE.redis.API.q('/metrics/' + encodeURIComponent(name) +
                               '?timeframe=' + me.timeframe).then(function(d) {
            // lo zoom resta attivo tra i refresh (come i chart PVE); si
            // azzera solo cambiando istanza o timeframe
            var resetZoom = me._loadedName !== name ||
                me._loadedTf !== me.timeframe || !me._zoom;
            me._loadedName = name;
            me._loadedTf = me.timeframe;
            var fmtDate = 'Y-m-d';
            var fmtTime = me.timeframe === 'hour' ? 'H:i:s' : 'H:i';
            me.points = (d.points || []).map(function(p) {
                var t = new Date(p.time * 1000);
                var values = {};
                me.series.forEach(function(s) {
                    var v = p[s.field];
                    values[s.field] = v === null || v === undefined ? 0 :
                        Math.round(v / s.scale * 100) / 100;
                });
                return {
                    dlabel: Ext.Date.format(t, fmtDate),
                    tlabel: Ext.Date.format(t, fmtTime),
                    ts: p.time,
                    values: values,
                };
            });
            if (resetZoom) {
                me._zoom = { start: 0, end: -1, ymin: null, ymax: null };
            } else {
                // clamp ai nuovi limiti (nuovi punti in coda)
                me._zoom.start = Math.min(me._zoom.start,
                    Math.max(0, me.points.length - 1));
                if (me._zoom.end >= 0) {
                    me._zoom.end = Math.min(me._zoom.end,
                        me.points.length - 1);
                }
            }
            me._applyView();
            me._syncUndo();
        });
    },

    draw: function() {
        var me = this;
        var ctx = me.ctx;
        var el = me.getEl();
        if (!ctx || !el) { return; }
        var w = Math.max(el.getWidth(true), 40);
        var h = Math.max(el.getHeight(true), 30);
        ctx.clearRect(0, 0, w, h);

        // colori dal tema PVE (identici a Proxmox.widget.RRDChart)
        var cs;
        try { cs = getComputedStyle(document.documentElement); }
        catch (e) { cs = null; }
        var gridColor = (cs && cs.getPropertyValue('--pwt-chart-grid-stroke')
                        .trim()) || '#4d4d4d';
        var textColor = (cs && cs.getPropertyValue('--pwt-text-color').trim())
            || '#f2f2f2';
        var axisColor = (cs && cs.getPropertyValue('--pwt-chart-primary')
                        .trim()) || '#0060a4';

        var padLeft = 52, padRight = 33, padTop = 6, padBottom = 54;
        var plotW = w - padLeft - padRight;
        var plotH = h - padTop - padBottom;
        var i;

        ctx.font = '13px sans-serif';
        ctx.fillStyle = textColor;
        ctx.textAlign = 'right';

        if (!me.view.length) {
            ctx.textAlign = 'left';
            ctx.fillText(gettext('Nessun dato'), padLeft + 8,
                         padTop + Math.round(plotH / 2) + 4);
            return;
        }

        // massimo su tutte le serie (asse condiviso, come Ext)
        var max = 0;
        me.view.forEach(function(p) {
            me.series.forEach(function(s) {
                var v = p.values[s.field];
                if (v > max) { max = v; }
            });
        });
        var scale = me._niceTicks(max, plotH, me.powerOfTwo);
        var axisMax = scale.max;
        var ticks = scale.ticks;

        // zoom verticale (crosszoom): l'asse va da ymin a ymax
        var zy = me._zoom && me._zoom.ymin !== null &&
            me._zoom.ymin !== undefined && me._zoom.ymax !== null;
        var ymin = zy ? Math.max(0, me._zoom.ymin) : 0;
        var ymax = zy ? Math.min(axisMax, Math.max(ymin, me._zoom.ymax))
            : axisMax;
        if (ymax - ymin <= 0) { ymax = ymin + 1; }
        if (zy) {
            ticks = me._niceTicksRange(ymin, ymax, plotH, me.powerOfTwo);
        }
        me._lastY = { min: ymin, max: ymax };

        // come RRDChart: l'intervallo VISIBILE è la finestra del timeframe
        // (tEnd = ultimo campione ≈ ora), col crosszoom diventa la fetta
        // selezionata; i punti sono mappati per TEMPO, non per indice
        var tEnd = me.view[me.view.length - 1].ts;
        var winSpan = ({ hour: 3600, day: 86400, week: 604800,
                         month: 2592000 })[me.timeframe] || 86400;
        var tStart = me._zoom && me._zoom.end >= 0
            ? me.view[0].ts
            : tEnd - winSpan;
        var tSpan = tEnd - tStart;
        var px = function(ts) {
            return me.view.length === 1 ? padLeft :
                Math.round(padLeft + plotW * (ts - tStart) / tSpan);
        };
        var py = function(v) {
            return Math.round(padTop + plotH *
                              (1 - (v - ymin) / (ymax - ymin)));
        };

        // GRIGLIA verticale: copia ESATTA dell'asse Time di ExtJS usato da
        // Proxmox.widget.RRDChart (estStepSize=20px, timeBuckets di
        // Ext.chart.axis.segmenter.Time). Risultato: 1 minuto per l'ora,
        // 30 minuti per il giorno, 6 ore per la settimana, 12 ore per il
        // mese; tick allineati come Ext.Date.align; con lo zoom lo step
        // si ricalcola sullo span visibile come fa ExtJS
        // intervallo di dati coperto da estStepSize=20 pixel (come ExtJS)
        var estRangeMs = Math.ceil(tSpan * 1000 / plotW * 20);
        var buckets = [
            { u: 31536000, steps: [1, 2, 5, 10, 20, 50, 100, 200, 500] },
            { u: 2592000, steps: [1, 3, 6] },
            { u: 86400, steps: [1, 7, 14] },
            { u: 3600, steps: [1, 6, 12] },
            { u: 60, steps: [1, 5, 15, 30] },
            { u: 1, steps: [1, 5, 15, 30] },
            { u: 0.001, steps: [1, 2, 5, 10, 20, 50, 100, 200, 500] },
        ];
        var gunit = 60, gstep = 1;
        if (tSpan > 0) {
            for (var bi = 0; bi < buckets.length; bi++) {
                var bu = buckets[bi];
                var bd = Math.floor(estRangeMs / (bu.u * 1000));
                if (bd > 0) {
                    gstep = bu.steps[bu.steps.length - 1];
                    for (var bc = 0; bc < bu.steps.length; bc++) {
                        if (bd <= bu.steps[bc]) {
                            gstep = bu.steps[bc];
                            break;
                        }
                    }
                    gunit = bu.u;
                    break;
                }
            }
        }
        var gspan = gstep * gunit;
        // primo tick allineato (Ext.Date.align: multiplo intero di step*unit)
        var gfrom = Math.floor(tStart / gspan) * gspan;
        var gstart = gfrom + Math.ceil((tStart - gfrom) / gspan) * gspan;

        ctx.lineWidth = 1;
        ctx.strokeStyle = gridColor;
        if (tSpan > 0 && gspan > 0) {
            for (var gt = gstart; gt <= tEnd; gt += gspan) {
                var vx = Math.round(padLeft +
                    plotW * (gt - tStart) / tSpan) + 0.5;
                if (vx > padLeft + plotW) { break; }
                ctx.beginPath();
                ctx.moveTo(vx, padTop);
                ctx.lineTo(vx, padTop + plotH);
                ctx.stroke();
            }
        }

        // griglia orizzontale grigia sui tick superiori (non sull'ultimo)
        for (i = 0; i < ticks.length - 1; i++) {
            var gy = py(ticks[i]) + 0.5;
            ctx.beginPath();
            ctx.moveTo(padLeft, gy);
            ctx.lineTo(w - padRight, gy);
            ctx.stroke();
        }

        // assi BLU #0060a4 come PVE (Y a sinistra, X sul tick 0 in basso)
        ctx.strokeStyle = axisColor;
        ctx.beginPath();
        ctx.moveTo(padLeft + 0.5, padTop);
        ctx.lineTo(padLeft + 0.5, padTop + plotH);
        ctx.lineTo(w - padRight, padTop + plotH + 0.5);
        ctx.stroke();

        // etichette di valore a sinistra sui tick (unità SI, come PVE)
        ctx.fillStyle = textColor;
        ctx.textAlign = 'right';
        for (i = 0; i < ticks.length; i++) {
            var val = ticks[i];
            var ly = py(val);
            ctx.fillText(me._convertToUnits(val, me.powerOfTwo),
                         padLeft - 6, ly + 4);
        }

        // unità dell'asse in basso, sotto l'ultimo tick (come PVE)
        if (me.unit) {
            ctx.fillText(me.unit, padLeft - 6, padTop + plotH + 17);
        }
        ctx.textAlign = 'left';

        // serie: area sotto la linea + linea, per ogni serie (come RRDChart),
        // ritagliate sull'area del plot (zoom verticale)
        ctx.save();
        ctx.beginPath();
        ctx.rect(padLeft, padTop, plotW, plotH);
        ctx.clip();
        me.series.forEach(function(s) {
            var vals = function(idx) {
                var v = me.view[idx].values[s.field];
                return v === undefined ? 0 : v;
            };
            ctx.fillStyle = me._rgba(s.color, 0.6);
            ctx.beginPath();
            me.view.forEach(function(p, idx) {
                if (idx === 0) { ctx.moveTo(px(p.ts), py(vals(idx))); }
                else { ctx.lineTo(px(p.ts), py(vals(idx))); }
            });
            ctx.lineTo(px(tEnd), padTop + plotH);
            ctx.lineTo(padLeft, padTop + plotH);
            ctx.closePath();
            ctx.fill();

            ctx.strokeStyle = s.color;
            ctx.lineWidth = 1.5;
            ctx.beginPath();
            me.view.forEach(function(p, idx) {
                if (idx === 0) { ctx.moveTo(px(p.ts), py(vals(idx))); }
                else { ctx.lineTo(px(p.ts), py(vals(idx))); }
            });
            ctx.stroke();
        });
        ctx.restore();

        // etichette temporali sui TICK DELLA GRIGLIA come l'asse Time di
        // ExtJS (formato Y-m-d su H:i:s, due righe); si salta una etichetta
        // solo quando si sovrapporrebbe alla precedente
        ctx.fillStyle = textColor;
        ctx.font = '12px sans-serif';
        var lastLabelX = -1e9;
        if (tSpan > 0 && gspan > 0) {
            for (var lt = gstart; lt <= tEnd; lt += gspan) {
                var llx = Math.round(padLeft +
                    plotW * (lt - tStart) / tSpan);
                if (llx < lastLabelX + 70) { continue; }
                lastLabelX = llx;
                var ld = new Date(lt * 1000);
                ctx.textAlign = 'center';
                ctx.fillText(Ext.Date.format(ld, 'Y-m-d'),
                             llx, padTop + plotH + 33);
                ctx.fillText(Ext.Date.format(ld, 'H:i:s'),
                             llx, padTop + plotH + 48);
            }
        }
        ctx.textAlign = 'left';

        // overlay della selezione di zoom in corso (rettangolo 2D come il
        // crosszoom di RRDChart)
        if (me._drag && me._drag.x1 !== null && me._drag.y1 !== null) {
            var rx = Math.min(me._drag.x0, me._drag.x1);
            var ry = Math.min(me._drag.y0, me._drag.y1);
            var rw = Math.abs(me._drag.x1 - me._drag.x0);
            var rh = Math.abs(me._drag.y1 - me._drag.y0);
            ctx.fillStyle = 'rgba(0,96,164,0.25)';
            ctx.fillRect(rx, ry, rw, rh);
            ctx.strokeStyle = axisColor;
            ctx.lineWidth = 1;
            ctx.strokeRect(rx + 0.5, ry + 0.5, rw, rh);
        }
    },
});

// ---------------------------------------------------------------------------
// Griglia istanze (condivisa tra Dashboard e scheda Istanze)
// ---------------------------------------------------------------------------
Ext.define('PVE.redis.InstancesGrid', {
    extend: 'Ext.grid.Panel',
    alias: 'widget.prmInstancesGrid',

    title: gettext('Istanze Redis'),
    iconCls: 'fa fa-database',
    border: false,

    initComponent: function() {
        var me = this;
        me.store = Ext.create('Ext.data.Store', {
            fields: ['name', 'port', 'bind', 'version', 'binary', 'description',
                     'profile', 'resources', 'enabled', 'status', 'live',
                     'cpu', 'mem', 'clients', 'ops', 'keys', 'uptime'],
            sorters: [{ property: 'name', direction: 'ASC' }],
        });
        me.columns = [
            { text: gettext('Stato'), dataIndex: 'status', width: 110,
              renderer: PVE.redis.Utils.statusRenderer },
            { text: gettext('Nome'), dataIndex: 'name', width: 160,
              renderer: function(v) {
                  return '<i class="fa fa-database"></i> ' + Ext.htmlEncode(v);
              } },
            { text: gettext('Porta'), dataIndex: 'port', width: 70 },
            { text: gettext('Bind'), dataIndex: 'bind', width: 110 },
            { text: gettext('Versione'), dataIndex: 'version', width: 80,
              renderer: function(v, m, rec) {
                  var lv = rec.get('live');
                  return Ext.htmlEncode((lv && lv.redis_version) || v || '-');
              } },
            { text: gettext('Memoria'), dataIndex: 'mem', width: 100,
              renderer: function(v, m, rec) {
                  var lv = rec.get('live');
                  if (lv && lv.used_memory_human) { return lv.used_memory_human; }
                  return PVE.redis.Utils.fmtBytes(v);
              } },
            { text: gettext('CPU %'), dataIndex: 'cpu', width: 80,
              renderer: function(v) {
                  return v === null || v === undefined ? '-' :
                      Number(v).toFixed(1);
              } },
            { text: gettext('Clienti'), dataIndex: 'clients', width: 70 },
            { text: gettext('Ops/sec'), dataIndex: 'ops', width: 80,
              renderer: function(v) {
                  return v === null || v === undefined ? '-' :
                      Number(v).toFixed(0);
              } },
            { text: gettext('Chiavi'), dataIndex: 'keys', width: 80,
              renderer: PVE.redis.Utils.fmtNum },
            { text: gettext('Profilo'), dataIndex: 'profile', width: 110,
              renderer: function(v) { return v || '-'; } },
            { text: gettext('Descrizione'), dataIndex: 'description',
              flex: 1, renderer: function(v) { return v || '-'; } },
        ];
        me.tbar = [
            {
                text: gettext('Crea'),
                iconCls: 'fa fa-plus-circle',
                handler: function() { PVE.redis.UI.createInstance(me.reload); },
            },
            '-',
            {
                text: gettext('Avvia'), iconCls: 'fa fa-play',
                handler: function() { me.action('start'); },
            },
            {
                text: gettext('Arresta'), iconCls: 'fa fa-stop',
                handler: function() { me.action('stop'); },
            },
            {
                text: gettext('Riavvia'), iconCls: 'fa fa-refresh',
                handler: function() { me.action('restart'); },
            },
            {
                text: gettext('Clona'), iconCls: 'fa fa-clone',
                handler: function() {
                    var r = me.selected();
                    if (r) { PVE.redis.UI.cloneInstance(r.get('name'),
                                                        me.reload); }
                },
            },
            {
                text: gettext('Log'), iconCls: 'fa fa-list-alt',
                handler: function() {
                    var r = me.selected();
                    if (r) { PVE.redis.UI.logsWindow(r.get('name')); }
                },
            },
            {
                text: gettext('Elimina'), iconCls: 'fa fa-trash-o',
                handler: function() {
                    var r = me.selected();
                    if (!r) { return; }
                    PVE.redis.Utils.confirm(gettext('Conferma'),
                        gettext('Eliminare l\'istanza') + ' "' +
                        r.get('name') + '"?',
                        function(btn) {
                            if (btn === 'yes') {
                                me.del(r.get('name'), false);
                            }
                        });
                },
            },
            '->',
            {
                text: gettext('Aggiorna'), iconCls: 'fa fa-refresh',
                handler: me.reload,
            },
        ];
        me.selModel = 'rowmodel';
        me.callParent();
        me.reload = me.reload.bind(me);
        me.action = me.action.bind(me);
        me.del = me.del.bind(me);
        PVE.redis.API.bus.on('refresh', me.reload, me);
        me.on('destroy', function() {
            PVE.redis.API.bus.un('refresh', me.reload, me);
            if (me._task) { Ext.TaskManager.stop(me._task); }
        });
        me.reload();
        me._task = Ext.TaskManager.start({
            run: me.reload,
            interval: 15000,
        });
    },

    selected: function() {
        return this.getSelection()[0] || null;
    },

    reload: function() {
        var me = this;
        var sel = me.selected();
        var selName = sel ? sel.get('name') : null;
        return PVE.redis.API.q('/instances').then(function(list) {
            return PVE.redis.API.q('/metrics/overview').then(function(ov) {
                var metrics = {};
                (ov.series || []).forEach(function(m) { metrics[m.name] = m; });
                list.forEach(function(i) {
                    var m = metrics[i.name] || {};
                    i.cpu = m.cpu;
                    i.mem = m.mem;
                    i.clients = m.clients;
                    i.ops = m.ops;
                    i.keys = m.keys;
                });
                me.getStore().loadData(list);
                PVE.redis.API.bus.fireEvent('instancesloaded', me, list);
                if (selName) {
                    var r = me.getStore().findRecord('name', selName, 0,
                                                     false, true, true);
                    if (r) { me.setSelection(r); }
                }
                return list;
            });
        }).catch(function(e) {
            Ext.Msg.alert(gettext('Errore'), e.message);
        });
    },

    action: function(act) {
        var me = this;
        var r = me.selected();
        if (!r) {
            Ext.Msg.alert(gettext('Errore'),
                          gettext('selezionare un\'istanza'));
            return;
        }
        PVE.redis.API.post('/instances/' + encodeURIComponent(r.get('name')) +
                           '/' + act).then(function() {
            setTimeout(me.reload, 700);
        }).catch(function(e) { Ext.Msg.alert(gettext('Errore'), e.message); });
    },

    del: function(name, keepData) {
        var me = this;
        PVE.redis.API.request('DELETE',
            '/instances/' + encodeURIComponent(name) +
            '?keep_data=' + (keepData ? 'true' : 'false')).then(function() {
            me.reload();
            PVE.redis.API.bus.fireEvent('instanceschanged');
        }).catch(function(e) { Ext.Msg.alert(gettext('Errore'), e.message); });
    },
});

// ---------------------------------------------------------------------------
// Finestre modali condivise
// ---------------------------------------------------------------------------
Ext.define('PVE.redis.UI', {
    singleton: true,

    changeDetail: function(cid, onDone) {
        var win = Ext.create('Ext.window.Window', {
            title: gettext('Modifica') + ' ' + cid,
            modal: true, width: 860, height: 620, layout: 'fit',
            items: [{
                xtype: 'panel',
                layout: 'border',
                items: [
                    {
                        region: 'north', border: false, height: 160,
                        itemId: 'info', padding: 8,
                        html: gettext('Caricamento...'),
                    },
                    {
                        region: 'center', xtype: 'textarea',
                        itemId: 'diff', readOnly: true,
                        fieldStyle: 'font-family: monospace; font-size: 11px;',
                    },
                ],
            }],
            buttons: [
                {
                    text: gettext('Applica a caldo'), itemId: 'applyHot',
                    iconCls: 'fa fa-bolt', hidden: true,
                },
                {
                    text: gettext('Applica con riavvio'), itemId: 'applyRestart',
                    iconCls: 'fa fa-refresh', hidden: true,
                },
                {
                    text: gettext('Rollback'), itemId: 'rollback',
                    iconCls: 'fa fa-undo', hidden: true,
                },
                {
                    text: gettext('Elimina'), itemId: 'drop',
                    iconCls: 'fa fa-trash-o', hidden: true,
                },
                { text: gettext('Chiudi'), handler: function() { win.close(); } },
            ],
        });
        win.show();
        var info = win.down('#info');
        var diff = win.down('#diff');
        var bHot = win.down('#applyHot');
        var bRest = win.down('#applyRestart');
        var bRoll = win.down('#rollback');
        var bDrop = win.down('#drop');
        PVE.redis.API.q('/changes/' + cid).then(function(c) {
            if (win.destroyed || !info || info.destroyed ||
                !diff || diff.destroyed) { return; }
            var v = c.validation || {};
            var fmtList = function(arr) {
                return (arr || []).map(function(x) {
                    return typeof x === 'string' ? x :
                        (x.message || x.type || '');
                }).join('<br/>');
            };
            var errs = fmtList(v.errors);
            var warns = fmtList(v.warnings);
            var notes = fmtList(v.notes);
            var impact = JSON.stringify(c.impact || {}, null, 2);
            info.setHtml(
                '<b>' + gettext('Stato') + ':</b> ' +
                Ext.htmlEncode(PVE.redis.Utils.changeStatusRenderer(c.status)
                               .replace(/<[^>]+>/g, '')) +
                '<br/><b>' + gettext('Attore') + ':</b> ' +
                Ext.htmlEncode(c.actor || '-') +
                ' &nbsp; <b>' + gettext('Commento') + ':</b> ' +
                Ext.htmlEncode(c.comment || '-') +
                '<br/><b>' + gettext('Validazione') + ':</b> ' +
                (v.ok ? '<span class="prm-ok">OK</span>'
                      : '<span class="prm-err">' +
                        gettext('ERRORI') + '</span>') +
                (errs ? '<br/><span class="prm-err">' + errs +
                       '</span>' : '') +
                (warns ? '<br/><span class="prm-warn">' + warns +
                        '</span>' : '') +
                (notes ? '<br/><span class="prm-off">' + notes +
                        '</span>' : '') +
                '<br/><b>' + gettext('Impatto') + ':</b> ' +
                Ext.htmlEncode(impact));
            diff.setValue(c.diff_unified || '');
            if (c.status === 'staged') {
                bHot.show();
                bRest.show();
                bDrop.show();
            } else if (c.status === 'applied' || c.status === 'failed') {
                bRoll.show();
            }
            var apply = function(allowRestart) {
                PVE.redis.API.post('/changes/' + cid + '/apply',
                    { allow_restart: allowRestart }).then(function() {
                    win.close();
                    if (onDone) { onDone(); }
                    PVE.redis.API.bus.fireEvent('refresh');
                }).catch(function(e) {
                    Ext.Msg.alert(gettext('Errore'), e.message);
                });
            };
            bHot.on('click', function() { apply(false); });
            bRest.on('click', function() { apply(true); });
            bRoll.on('click', function() {
                PVE.redis.API.post('/changes/' + cid + '/rollback')
                    .then(function() {
                        win.close();
                        if (onDone) { onDone(); }
                        PVE.redis.API.bus.fireEvent('refresh');
                    }).catch(function(e) {
                        Ext.Msg.alert(gettext('Errore'), e.message);
                    });
            });
            bDrop.on('click', function() {
                PVE.redis.API.del('/changes/' + cid).then(function() {
                    win.close();
                    if (onDone) { onDone(); }
                    PVE.redis.API.bus.fireEvent('refresh');
                }).catch(function(e) {
                    Ext.Msg.alert(gettext('Errore'), e.message);
                });
            });
        }).catch(function(e) { Ext.Msg.alert(gettext('Errore'), e.message); });
    },

    createInstance: function(onDone) {
        var win = Ext.create('Ext.window.Window', {
            title: gettext('Crea istanza Redis'),
            modal: true, width: 560, layout: 'fit',
            items: [{
                xtype: 'form',
                bodyPadding: 10,
                defaults: { labelWidth: 140, anchor: '100%' },
                items: [
                    { xtype: 'textfield', name: 'name', fieldLabel:
                      gettext('Nome'), allowBlank: false },
                    { xtype: 'numberfield', name: 'port', fieldLabel:
                      gettext('Porta'), value: 0, minValue: 0, maxValue: 65535 },
                    { xtype: 'textfield', name: 'bind', fieldLabel:
                      gettext('Bind'), value: '127.0.0.1' },
                    { xtype: 'textfield', name: 'guest_bind', fieldLabel:
                      gettext('Bind guest (IP privato)'),
                      emptyText: gettext('nessuno: solo loopback') },
                    { xtype: 'combo', name: 'binary', fieldLabel:
                      gettext('Binario'), store: Ext.create('Ext.data.Store', {
                          fields: ['path'], data: [],
                      }), displayField: 'path', valueField: 'path',
                      editable: false, forceSelection: true,
                      allowBlank: true,
                      emptyText: gettext('auto (apt)') },
                    { xtype: 'combo', name: 'apply_profile', fieldLabel:
                      gettext('Profilo'), store: Ext.create('Ext.data.Store', {
                          fields: ['name'], data: [],
                      }), displayField: 'name', valueField: 'name',
                      editable: false, forceSelection: true,
                      emptyText: gettext('nessuno') },
                    { xtype: 'textfield', name: 'description', fieldLabel:
                      gettext('Descrizione') },
                    { xtype: 'textarea', name: 'resources', fieldLabel:
                      gettext('Risorse (JSON)'), height: 60,
                      emptyText: '{"memory_max": "512M", "cpu_quota": 50}' },
                    { xtype: 'checkbox', name: 'start', fieldLabel:
                      gettext('Avvia subito'), checked: true },
                    { xtype: 'checkbox', name: 'enable', fieldLabel:
                      gettext('Abilita all\'avvio'), checked: true },
                ],
            }],
            buttons: [
                { text: gettext('Crea'), handler: function() {
                    var f = win.down('form').getForm();
                    if (!f.isValid()) { return; }
                    var v = f.getValues();
                    var body = {
                        name: v.name,
                        port: v.port || undefined,
                        bind: v.bind || undefined,
                        guest_bind: v.guest_bind || undefined,
                        binary: v.binary || undefined,
                        description: v.description || '',
                        apply_profile: v.apply_profile || undefined,
                        start: !!v.start,
                        enable: !!v.enable,
                    };
                    if (v.resources) {
                        body.resources =
                            PVE.redis.Utils.parseJSONField(v.resources, {});
                    }
                    PVE.redis.API.post('/instances', body).then(function() {
                        win.close();
                        if (onDone) { onDone(); }
                        PVE.redis.API.bus.fireEvent('refresh');
                    }).catch(function(e) {
                        Ext.Msg.alert(gettext('Errore'), e.message);
                    });
                } },
                { text: gettext('Annulla'), handler: function() { win.close(); } },
            ],
        });
        PVE.redis.API.q('/capabilities').then(function(c) {
            var combo = win.down('combo[name=binary]');
            if (!combo || combo.destroyed) { return; }
            var data = Object.keys(c.binaries || {}).map(function(p) {
                return { path: p };
            });
            combo.getStore().loadData(data);
        }).catch(function() {});
        PVE.redis.API.q('/profiles').then(function(p) {
            var combo = win.down('combo[name=apply_profile]');
            if (!combo || combo.destroyed) { return; }
            var data = Object.keys(p || {}).map(function(n) { return { name: n }; });
            combo.getStore().loadData(data);
        }).catch(function() {});
        win.show();
    },

    cloneInstance: function(name, onDone) {
        Ext.Msg.prompt(gettext('Clona istanza'), gettext('Nome della nuova istanza:'),
            function(btn, text) {
                if (btn !== 'ok' || !text) { return; }
                PVE.redis.API.post('/instances/' + encodeURIComponent(name) +
                                   '/clone', { new_name: text })
                    .then(function() {
                        if (onDone) { onDone(); }
                        PVE.redis.API.bus.fireEvent('refresh');
                    }).catch(function(e) {
                        Ext.Msg.alert(gettext('Errore'), e.message);
                    });
            });
    },

    logsWindow: function(name) {
        var win = Ext.create('Ext.window.Window', {
            title: gettext('Log') + ' - ' + name,
            modal: true, width: 900, height: 600, layout: 'fit',
            items: [{ xtype: 'textarea', readOnly: true, itemId: 'logs',
                      fieldStyle: 'font-family: monospace; font-size: 11px;' }],
            tbar: [
                { text: gettext('Aggiorna'), iconCls: 'fa fa-refresh',
                  handler: load },
                '->',
                { xtype: 'tbtext',
                  text: gettext('journalctl dell\'unit systemd') },
            ],
            buttons: [{ text: gettext('Chiudi'),
                        handler: function() { win.close(); } }],
        });
        function load() {
            PVE.redis.API.q('/instances/' + encodeURIComponent(name) +
                            '/logs?lines=200').then(function(d) {
                if (win.destroyed) { return; }
                var ta = win.down('#logs');
                if (!ta || ta.destroyed) { return; }
                ta.setValue((d.logs || []).join('\n'));
            }).catch(function(e) {
                Ext.Msg.alert(gettext('Errore'), e.message);
            });
        }
        win.show();
        load();
    },

    editDirective: function(instance, d, onDone) {
        var isSecret = !!d.secret;
        var win = Ext.create('Ext.window.Window', {
            title: gettext('Direttiva') + ' ' + d.name,
            modal: true, width: 560, layout: 'fit',
            items: [{
                xtype: 'form',
                bodyPadding: 10,
                defaults: { labelWidth: 140, anchor: '100%' },
                items: [
                    { xtype: 'displayfield', fieldLabel: gettext('Sezione'),
                      value: d.section || 'Custom' },
                    { xtype: 'displayfield', fieldLabel: gettext('Tipo'),
                      value: d.type || 'string' },
                    { xtype: 'displayfield', fieldLabel: gettext('Attivo ora'),
                      value: isSecret
                          ? gettext('configurata (nascosta)')
                          : (d.active_value === null ||
                             d.active_value === undefined
                             ? '-' : String(d.active_value)) },
                    { xtype: 'displayfield', fieldLabel: gettext('Applicazione'),
                      value: d.hot ? gettext('a caldo (CONFIG SET)')
                        : gettext('richiede riavvio') },
                    isSecret ? {
                        // F-001: la password corrente non viene MAI mostrata
                        // né precompilata: campo vuoto = non modificare
                        xtype: 'textfield', inputType: 'password',
                        name: 'value',
                        fieldLabel: gettext('Nuovo valore'),
                        emptyText: gettext('vuoto = password invariata'),
                        value: '',
                    } : (d.enum && d.enum.length ? {
                        xtype: 'combo', name: 'value', fieldLabel:
                        gettext('Valore'), value: d.value,
                        store: d.enum, editable: true, forceSelection: false,
                    } : {
                        xtype: 'textfield', name: 'value', fieldLabel:
                        gettext('Valore'), value: d.value,
                    }),
                    { xtype: 'textarea', readOnly: true, fieldLabel:
                      gettext('Descrizione'), value: d.description || '',
                      height: 60 },
                ],
            }],
            buttons: [
                { text: gettext('Salva (staging)'), handler: function() {
                    var v = win.down('form').getForm().getValues().value;
                    if (isSecret && !v) {
                        Ext.Msg.alert(gettext('Nessuna modifica'),
                            gettext('Inserire un nuovo valore per modificare') +
                            ' ' + d.name);
                        return;
                    }
                    var body = { directives: {}, comment:
                        'modifica direttiva ' + d.name };
                    body.directives[d.name] = v;
                    PVE.redis.API.put('/instances/' +
                        encodeURIComponent(instance) + '/config', body)
                        .then(function(ch) {
                            win.close();
                            PVE.redis.UI.changeDetail(ch.id, onDone);
                        }).catch(function(e) {
                            Ext.Msg.alert(gettext('Errore'), e.message);
                        });
                } },
                { text: gettext('Annulla'), handler: function() { win.close(); } },
            ],
        });
        win.show();
    },

    configEditor: function(instance, onDone) {
        var win = Ext.create('Ext.window.Window', {
            title: gettext('Editor completo') + ' - ' + instance,
            modal: true, width: 960, height: 680, layout: 'fit',
            items: [{ xtype: 'textarea', itemId: 'editor',
                      fieldStyle: 'font-family: monospace; font-size: 12px;' }],
            tbar: [
                { text: gettext('Valida'), iconCls: 'fa fa-check-square-o',
                  handler: function() {
                      var text = win.down('#editor').getValue();
                      PVE.redis.API.post('/instances/' +
                          encodeURIComponent(instance) + '/config/validate',
                          { text: text }).then(function(r) {
                          var msg = (r.errors || []).join('\n') ||
                              gettext('configurazione valida');
                          var ws = (r.warnings || []).join('\n');
                          Ext.Msg.show({
                              title: gettext('Validazione'),
                              message: msg + (ws ? '\n\n' +
                                  gettext('Avvisi') + ':\n' + ws : ''),
                              buttons: Ext.Msg.OK,
                              maxWidth: 700,
                          });
                      }).catch(function(e) {
                          Ext.Msg.alert(gettext('Errore'), e.message);
                      });
                  } },
                { text: gettext('Diff con disco'), iconCls: 'fa fa-columns',
                  handler: function() {
                      var text = win.down('#editor').getValue();
                      PVE.redis.API.post('/instances/' +
                          encodeURIComponent(instance) + '/config/diff',
                          { text: text }).then(function(r) {
                          var w = Ext.create('Ext.window.Window', {
                              title: gettext('Differenze'),
                              modal: true, width: 900, height: 600,
                              layout: 'fit',
                              items: [{ xtype: 'textarea', readOnly: true,
                                        value: r.unified || '',
                                        fieldStyle: 'font-family: monospace;' }],
                              buttons: [{ text: gettext('Chiudi'),
                                          handler: function() { w.close(); } }],
                          });
                          w.show();
                      }).catch(function(e) {
                          Ext.Msg.alert(gettext('Errore'), e.message);
                      });
                  } },
                { text: gettext('Salva (staging)'), iconCls: 'fa fa-save',
                  handler: function() {
                      var text = win.down('#editor').getValue();
                      PVE.redis.API.put('/instances/' +
                          encodeURIComponent(instance) + '/config/raw',
                          { text: text, comment: gettext('modifica editor') })
                          .then(function(ch) {
                              win.close();
                              PVE.redis.UI.changeDetail(ch.id, onDone);
                          }).catch(function(e) {
                              Ext.Msg.alert(gettext('Errore'), e.message);
                          });
                  } },
            ],
            buttons: [{ text: gettext('Chiudi'),
                        handler: function() { win.close(); } }],
        });
        win.show();
        PVE.redis.API.q('/instances/' + encodeURIComponent(instance) + '/config')
            .then(function(c) {
                if (win.destroyed) { return; }
                var ed = win.down('#editor');
                if (!ed || ed.destroyed) { return; }
                ed.setValue(c.disk_text || '');
            }).catch(function(e) {
                Ext.Msg.alert(gettext('Errore'), e.message);
            });
    },

    configDiff: function(instance) {
        PVE.redis.API.q('/instances/' + encodeURIComponent(instance) + '/config')
            .then(function(c) {
                var cmp = c.comparison && c.comparison.active_vs_disk;
                var lines = [];
                lines.push(gettext('Confronto configurazione attiva / disco'));
                lines.push('=========================================');
                if (!c.running) {
                    lines.push(gettext('istanza non in esecuzione'));
                } else if (!cmp) {
                    lines.push(gettext('nessuna differenza rilevata'));
                } else {
                    (cmp.only_active || []).forEach(function(k) {
                        lines.push('+ ' + k + gettext(' (solo attiva)'));
                    });
                    (cmp.different || []).forEach(function(e) {
                        lines.push('~ ' + e.name + ':\n    attiva: ' + e.active +
                                   '\n    disco:  ' + e.disk);
                    });
                }
                var w = Ext.create('Ext.window.Window', {
                    title: gettext('Attivo / disco') + ' - ' + instance,
                    modal: true, width: 700, height: 500, layout: 'fit',
                    items: [{ xtype: 'textarea', readOnly: true,
                              value: lines.join('\n'),
                              fieldStyle: 'font-family: monospace;' }],
                    buttons: [{ text: gettext('Chiudi'),
                                handler: function() { w.close(); } }],
                });
                w.show();
            }).catch(function(e) {
                Ext.Msg.alert(gettext('Errore'), e.message);
            });
    },

    historyWindow: function(instance, onDone) {
        var win = Ext.create('Ext.window.Window', {
            title: gettext('Cronologia versioni'),
            modal: true, width: 760, height: 520, layout: 'fit',
            items: [{
                xtype: 'grid',
                itemId: 'grid',
                store: Ext.create('Ext.data.Store', {
                    fields: ['instance', 'entry', 'meta'],
                }),
                columns: [
                    { text: gettext('Istanza'), dataIndex: 'instance',
                      width: 150 },
                    { text: gettext('Versione'), dataIndex: 'entry',
                      width: 200 },
                    { text: gettext('Autore'), dataIndex: 'meta', width: 140,
                      renderer: function(v) { return v.actor || '-'; } },
                    { text: gettext('Motivo'), dataIndex: 'meta', flex: 1,
                      renderer: function(v) { return v.comment || '-'; } },
                ],
            }],
            tbar: [
                { text: gettext('Ripristina'), iconCls: 'fa fa-undo',
                  handler: function() {
                      var r = win.down('#grid').getSelection()[0];
                      if (!r) { return; }
                      PVE.redis.Utils.confirm(gettext('Conferma'),
                          gettext('Ripristinare questa versione? '
                                  + '(crea una modifica in staging)'),
                          function(btn) {
                              if (btn !== 'yes') { return; }
                              PVE.redis.API.post('/history/' +
                                  encodeURIComponent(r.get('instance')) + '/' +
                                  encodeURIComponent(r.get('entry')) +
                                  '/restore').then(function(ch) {
                                  win.close();
                                  PVE.redis.UI.changeDetail(ch.id, onDone);
                              }).catch(function(e) {
                                  Ext.Msg.alert(gettext('Errore'), e.message);
                              });
                          });
                  } },
            ],
            buttons: [{ text: gettext('Chiudi'),
                        handler: function() { win.close(); } }],
        });
        win.show();
        PVE.redis.API.q('/history' + (instance ? '?instance=' +
            encodeURIComponent(instance) : '')).then(function(list) {
            var g = win.down('#grid');
            if (!g || g.destroyed) { return; }
            g.getStore().loadData(list);
        }).catch(function(e) {
            Ext.Msg.alert(gettext('Errore'), e.message);
        });
    },

    aclEditor: function(instance, user, onDone) {
        user = user || {};
        var win = Ext.create('Ext.window.Window', {
            title: gettext('Utente ACL') + ' - ' + instance,
            modal: true, width: 600, layout: 'fit',
            items: [{
                xtype: 'form',
                bodyPadding: 10,
                defaults: { labelWidth: 140, anchor: '100%' },
                items: [
                    { xtype: 'textfield', name: 'username', fieldLabel:
                      gettext('Nome utente'), value: user.name || '',
                      allowBlank: false },
                    { xtype: 'checkbox', name: 'on', fieldLabel:
                      gettext('Abilitato'), checked: user.on !== false },
                    { xtype: 'checkbox', name: 'nopass', fieldLabel:
                      gettext('Senza password'), checked: !!user.nopass },
                    { xtype: 'textfield', name: 'password', fieldLabel:
                      gettext('Password'), inputType: 'password',
                      value: '',
                      emptyText: gettext('vuota = non modificare') },
                    { xtype: 'textarea', name: 'keys', fieldLabel:
                      gettext('Pattern chiavi'), height: 60,
                      value: (user.keys || []).join('\n'),
                      emptyText: 'app:*\nprefisso:*' },
                    { xtype: 'textarea', name: 'channels', fieldLabel:
                      gettext('Canali Pub/Sub'), height: 50,
                      value: (user.channels || []).join('\n'),
                      emptyText: 'notizie:*' },
                    { xtype: 'textfield', name: 'commands', fieldLabel:
                      gettext('Comandi'), value: user.commands ||
                        '+@all -@admin -@dangerous' },
                    { xtype: 'textarea', name: 'selectors', fieldLabel:
                      gettext('Selettori'), height: 40,
                      value: (user.selectors || []).join('\n') },
                    { xtype: 'textfield', name: 'comment', fieldLabel:
                      gettext('Commento'), value: user.comment || '' },
                ],
            }],
            buttons: [
                { text: gettext('Salva e applica'), handler: function() {
                    var f = win.down('form').getForm();
                    if (!f.isValid()) { return; }
                    var v = f.getValues();
                    var lines = function(s) {
                        return s ? s.split('\n').map(function(x) {
                            return x.trim();
                        }).filter(function(x) { return x; }) : [];
                    };
                    var body = {
                        name: v.username,
                        on: !!v.on,
                        nopass: !!v.nopass,
                        keys: lines(v.keys),
                        channels: lines(v.channels),
                        commands: v.commands || '',
                        selectors: lines(v.selectors),
                        comment: v.comment || '',
                    };
                    if (v.password) { body.password = v.password; }
                    PVE.redis.API.put('/instances/' +
                        encodeURIComponent(instance) + '/acl/users/' +
                        encodeURIComponent(body.name), body).then(function() {
                        win.close();
                        if (onDone) { onDone(); }
                    }).catch(function(e) {
                        Ext.Msg.alert(gettext('Errore'), e.message);
                    });
                } },
                { text: gettext('Annulla'), handler: function() { win.close(); } },
            ],
        });
        win.show();
    },

    workloadEditor: function(rec, onDone) {
        var b = rec.binding || {};
        var win = Ext.create('Ext.window.Window', {
            title: gettext('Workload') + ' ' + rec.vmid,
            modal: true, width: 600, layout: 'fit',
            items: [{
                xtype: 'form',
                bodyPadding: 10,
                defaults: { labelWidth: 140, anchor: '100%' },
                items: [
                    { xtype: 'displayfield', fieldLabel: gettext('Risorsa PVE'),
                      value: rec.type + ' ' + rec.vmid +
                          (rec.name ? ' (' + rec.name + ')' : '') },
                    { xtype: 'combo', name: 'instance', fieldLabel:
                      gettext('Istanza Redis'), value: b.instance,
                      store: Ext.create('Ext.data.Store', {
                          fields: ['name'], data: [],
                      }), displayField: 'name', valueField: 'name',
                      editable: false, forceSelection: true,
                      allowBlank: false },
                    { xtype: 'textfield', name: 'username', fieldLabel:
                      gettext('Utente ACL'), value: b.username || 'w' + rec.vmid,
                      allowBlank: false },
                    { xtype: 'textfield', name: 'password', fieldLabel:
                      gettext('Password'), inputType: 'password',
                      value: '',
                      emptyText: gettext('vuota = generata/inalterata') },
                    { xtype: 'textarea', name: 'keys', fieldLabel:
                      gettext('Pattern chiavi'), height: 50,
                      value: (b.keys || []).join('\n') },
                    { xtype: 'textarea', name: 'channels', fieldLabel:
                      gettext('Canali Pub/Sub'), height: 40,
                      value: (b.channels || []).join('\n') },
                    { xtype: 'combo', name: 'perms', fieldLabel:
                      gettext('Permessi (preset)'),
                      value: b.perms || 'rw',
                      store: ['rw', 'ro', 'pubsub', 'custom'],
                      editable: false, forceSelection: true,
                      listeners: {
                          change: function(c, nv) {
                              var f = win.down('textfield[name=commands]');
                              if (f) { f.setDisabled(nv !== 'custom'); }
                          },
                      } },
                    { xtype: 'textfield', name: 'commands', fieldLabel:
                      gettext('Comandi (solo preset custom)'),
                      value: b.commands ||
                          '+@read +@write -@admin -@dangerous',
                      disabled: (b.perms || 'rw') !== 'custom' },
                    { xtype: 'combo', name: 'net_policy', fieldLabel:
                      gettext('Policy rete'), value: b.net_policy || 'allow',
                      store: ['allow', 'deny'], editable: false },
                    { xtype: 'textfield', name: 'comment', fieldLabel:
                      gettext('Commento'), value: b.comment || '' },
                ],
            }],
            buttons: [
                { text: gettext('Salva'), handler: function() {
                    var f = win.down('form').getForm();
                    if (!f.isValid()) { return; }
                    var v = f.getValues();
                    var lines = function(s) {
                        return s ? s.split('\n').map(function(x) {
                            return x.trim();
                        }).filter(function(x) { return x; }) : [];
                    };
                    var body = {
                        instance: v.instance,
                        username: v.username,
                        keys: lines(v.keys),
                        channels: lines(v.channels),
                        perms: v.perms || 'rw',
                        commands: v.commands || '',
                        net_policy: v.net_policy,
                        comment: v.comment || '',
                    };
                    if (v.password) { body.password = v.password; }
                    PVE.redis.API.put('/workloads/' + rec.vmid, body)
                        .then(function() {
                            win.close();
                            if (onDone) { onDone(); }
                        }).catch(function(e) {
                            Ext.Msg.alert(gettext('Errore'), e.message);
                        });
                } },
                { text: gettext('Annulla'), handler: function() { win.close(); } },
            ],
        });
        PVE.redis.API.q('/instances').then(function(list) {
            var combo = win.down('combo[name=instance]');
            if (!combo || combo.destroyed) { return; }
            combo.getStore().loadData(
                list.map(function(i) { return { name: i.name }; }));
        }).catch(function() {});
        win.show();
    },

    localUserEditor: function(user, onDone) {
        user = user || {};
        var win = Ext.create('Ext.window.Window', {
            title: user.username ? gettext('Cambia password') :
                gettext('Nuovo utente locale'),
            modal: true, width: 460, layout: 'fit',
            items: [{
                xtype: 'form',
                bodyPadding: 10,
                defaults: { labelWidth: 140, anchor: '100%' },
                items: [
                    user.username ? {
                        xtype: 'displayfield', fieldLabel: gettext('Utente'),
                        value: user.username,
                    } : {
                        xtype: 'textfield', name: 'username', fieldLabel:
                        gettext('Utente'), allowBlank: false,
                    },
                    { xtype: 'textfield', name: 'password', fieldLabel:
                      gettext('Password'), inputType: 'password',
                      allowBlank: !user.username },
                    user.username ? { xtype: 'hidden', name: 'role',
                                      value: user.role } : {
                        xtype: 'combo', name: 'role', fieldLabel:
                        gettext('Ruolo'), store: ['admin', 'viewer'],
                        value: 'admin', editable: false,
                    },
                ],
            }],
            buttons: [
                { text: gettext('Salva'), handler: function() {
                    var f = win.down('form').getForm();
                    if (!f.isValid()) { return; }
                    var v = f.getValues();
                    var done = function() {
                        win.close();
                        if (onDone) { onDone(); }
                    };
                    if (user.username) {
                        PVE.redis.API.put('/auth/users/' +
                            encodeURIComponent(user.username) + '/password',
                            { password: v.password }).then(done)
                            .catch(function(e) {
                                Ext.Msg.alert(gettext('Errore'), e.message);
                            });
                    } else {
                        PVE.redis.API.post('/auth/users', {
                            username: v.username,
                            password: v.password,
                            role: v.role || 'admin',
                        }).then(done).catch(function(e) {
                            Ext.Msg.alert(gettext('Errore'), e.message);
                        });
                    }
                } },
                { text: gettext('Annulla'), handler: function() { win.close(); } },
            ],
        });
        win.show();
    },
});

// ---------------------------------------------------------------------------
// Card: Dashboard — riepilogo stile Sommario PVE (barre CPU/RAM/disco e
// dettagli istanza) + grafici delle prestazioni, tutti in colore oliva
// ---------------------------------------------------------------------------
Ext.define('PVE.redis.CardDashboard', {
    extend: 'Ext.panel.Panel',
    alias: 'widget.prmDashboardCard',

    // come pveNodeSummary: pannello scrollabile con itemcontainer a colonne
    scrollable: true,
    border: false,

    metrics: [
        // come i pannelli proxmoxRRDChart del Sommario: titolo semplice,
        // serie con palette PVE; singole tutte oliva, doppia hit/miss
        // con i colori nativi delle serie 1 e 2
        { id: 'cpu', title: gettext('Utilizzo CPU (%)'),
          series: [{ field: 'cpu', color: '#94ae0a',
                     title: gettext('Utilizzo CPU') }],
          unit: 'percent', powerOfTwo: false },
        { id: 'mem', title: gettext('Utilizzo memoria (MiB)'),
          series: [{ field: 'mem', color: '#94ae0a',
                     title: gettext('Memoria'), scale: 1048576 }],
          unit: 'MiB', powerOfTwo: true },
        { id: 'ops', title: gettext('Operazioni/sec'),
          series: [{ field: 'ops', color: '#94ae0a',
                     title: gettext('Operazioni/sec') }],
          unit: '', powerOfTwo: false },
        { id: 'clients', title: gettext('Client'),
          series: [{ field: 'clients', color: '#94ae0a',
                     title: gettext('Client') }],
          unit: '', powerOfTwo: false },
        { id: 'hits', title: gettext('Hit / Miss chiavi'),
          series: [{ field: 'hits', color: '#94ae0a', title: gettext('Hit') },
                   { field: 'misses', color: '#115fa6',
                     title: gettext('Miss') }],
          unit: '', powerOfTwo: false },
        { id: 'cmds', title: gettext('Comandi processati'),
          series: [{ field: 'cmds', color: '#94ae0a',
                     title: gettext('Comandi') }],
          unit: '', powerOfTwo: false },
        { id: 'keys', title: gettext('Chiavi'),
          series: [{ field: 'keys', color: '#94ae0a',
                     title: gettext('Chiavi') }],
          unit: '', powerOfTwo: false },
    ],

    fmtLatency: function(us) {
        if (us === null || us === undefined || isNaN(us)) {
            return gettext('N/D');
        }
        us = Number(us);
        if (us < 1000) {
            // 2 decimali solo se frazionari (coerenti con la percentuale)
            var r = Math.round(us * 100) / 100;
            return (r % 1 === 0 ? r : r.toFixed(2)) + ' \u00b5s';
        }
        return (us / 1000).toFixed(2) + ' ms';
    },

    fmtUptime: function(sec) {
        if (sec === null || sec === undefined || isNaN(sec)) {
            return gettext('N/D');
        }
        var s = Math.max(0, Math.floor(Number(sec)));
        var d = Math.floor(s / 86400);
        var hh = Math.floor((s % 86400) / 3600);
        var mm = Math.floor((s % 3600) / 60);
        var ss = s % 60;
        var pad = function(n) { return (n < 10 ? '0' : '') + n; };
        var t = pad(hh) + ':' + pad(mm) + ':' + pad(ss);
        return d ? (d + (d === 1 ? ' ' + gettext('giorno') :
                        ' ' + gettext('giorni')) + ' ' + t) : t;
    },

    fmtPct: function(part, total) {
        if (!(total > 0) || part === null || part === undefined) {
            return null;
        }
        return Math.round(Math.min(100, part / total * 100) * 100) / 100;
    },

    // Riepilogo con i widget NATIVI pmxInfoWidget (stessa
    // struttura grafica e comportamento di Proxmox.panel.StatusView del
    // Sommario: icona + titolo + valore a destra + progressbar con soglie
    // warning/critical, tipografia e colori del tema).
    updateSummary: function(inst, live, cpu, upd) {
        var me = this;
        var U = PVE.redis.Utils;
        live = live || {};
        var w = me.widgets;
        var bar = function(v) {
            return v === null || v === undefined ? undefined :
                Math.min(1, Math.max(0, v / 100));
        };

        var cpuPct = (cpu === null || cpu === undefined || isNaN(cpu)) ?
            null : Number(cpu);
        w.cpu.updateValue(cpuPct === null ? gettext('N/D') :
            cpuPct.toFixed(2) + '%', bar(cpuPct));

        // RAM: contro maxmemory se impostato, altrimenti contro il picco
        var memPct = null;
        var memTxt = live.used_memory_human || gettext('N/D');
        if (live.maxmemory > 0) {
            memPct = me.fmtPct(live.used_memory, live.maxmemory);
            if (memPct !== null) {
                memTxt = memPct.toFixed(2) + '% (' +
                    live.used_memory_human + ' ' + gettext('di') + ' ' +
                    live.maxmemory_human + ')';
            }
        } else if (live.used_memory_peak > 0) {
            memPct = me.fmtPct(live.used_memory, live.used_memory_peak);
            if (memPct !== null) {
                memTxt = memPct.toFixed(2) + '% (' + live.used_memory_human +
                    ', ' + gettext('picco') + ' ' +
                    live.used_memory_peak_human + ')';
            }
        }
        w.memory.updateValue(memTxt, bar(memPct));

        var diskPct = null;
        var diskTxt = gettext('N/D');
        if (live.disk && live.disk.total > 0) {
            diskPct = me.fmtPct(live.disk.used, live.disk.total);
            diskTxt = diskPct.toFixed(2) + '% (' + U.fmtBytes(live.disk.used) +
                ' ' + gettext('di') + ' ' + U.fmtBytes(live.disk.total) + ')';
        }
        w.rootfs.updateValue(diskTxt, bar(diskPct));

        // Ritardo IO: percentuale in alto (2 decimali, senza parentesi),
        // latenza in µs/ms SOTTO la barra; entrambe allineate a destra
        // (scala della barra: 1 ms = 100%)
        var latUs = (live.avg_latency_us === null ||
            live.avg_latency_us === undefined || isNaN(live.avg_latency_us)) ?
            null : Number(live.avg_latency_us);
        var latPct = latUs === null ? null : Math.min(100, latUs / 10);
        w.wait.updateValue(latUs === null ? gettext('N/D') :
            latPct.toFixed(2) + '%',
            latUs === null ? undefined : latPct / 100);
        var waitSub = w.wait.getComponent('sub');
        if (waitSub) {
            waitSub.update({ text: latUs === null ? '' :
                me.fmtLatency(latUs) });
        }
        w.ops.updateValue(U.fmtNum(live.instantaneous_ops_per_sec));
        w.clients.updateValue(live.connected_clients !== undefined ?
            String(live.connected_clients) : gettext('N/D'));
        // Versione Redis con stato aggiornamenti come PVE: l'icona del
        // widget (a sinistra del titolo) diventa la spunta verde se si è
        // all'ultima versione o il punto interrogativo giallo se c'è un
        // aggiornamento; la freccia verso gli Aggiornamenti del nodo
        // compare SOLO quando c'è un aggiornamento disponibile
        var verTxt = live.redis_version || gettext('N/D');
        var verIconCls;
        if (upd && upd.update_available === true) {
            verIconCls = 'fa fa-fw fa-question-circle warning';
        } else if (upd && upd.update_available === false) {
            verIconCls = 'fa fa-fw fa-check-circle good';
        } else {
            verIconCls = 'fa fa-fw fa-info-circle';
        }
        w.version.setIconCls(verIconCls);
        var verLab = w.version.getComponent('label');
        if (verLab) {
            verLab.update(Ext.apply(verLab.data, { iconCls: verIconCls }));
        }
        var verHtml = Ext.htmlEncode(verTxt);
        if (upd && upd.update_available === true) {
            verHtml += ' <a data-qtip="' +
                Ext.htmlEncode(gettext('Apri aggiornamenti')) +
                '" href="#v1:0:=node%2Fpve:4:31::::::">' +
                '<i class="fa black fa-chevron-right txt-shadow-hover"></i></a>';
        }
        w.version.updateValue(verHtml);

        // righe di dettaglio a larghezza piena (colspan 2), come le righe
        // di sistema del Sommario (CPU, Kernel, Modalità di avvio, ...)
        var d = me.detWidgets;
        var dash = '\u2013';
        var statusMeta = U.statusMeta(inst.status);
        d.status.updateValue(
            '<span class="' + statusMeta.cls + '">\u25CF</span> ' +
            Ext.htmlEncode(statusMeta.text));
        d.net.updateValue(
            U.arr(inst.bind).replace(/^\-\s*/, '') === '' ?
                (inst.port !== undefined ? String(inst.port) : dash) :
                U.arr(inst.bind) +
                (inst.port !== undefined ? ':' + inst.port : ''));
        d.prof.updateValue((inst.profile || dash) + ' / ' +
            (live.role || dash));
        d.aof.updateValue((live.aof_enabled === '1' ? gettext('attivo') :
            gettext('disattivo')) + ' / ' +
            (live.blocked_clients !== undefined
                ? String(live.blocked_clients) : dash));
        d.conns.updateValue(U.fmtNum(live.total_connections_received));
        d.cmds.updateValue(U.fmtNum(live.total_commands_processed));
        var hits = live.keyspace_hits !== undefined ? live.keyspace_hits :
            dash;
        var misses = live.keyspace_misses !== undefined ?
            live.keyspace_misses : dash;
        d.hits.updateValue(hits + ' / ' + misses);
        d.keys.updateValue(U.fmtNum(live.expired_keys) + ' / ' +
            U.fmtNum(live.evicted_keys));
        d.peak.updateValue((live.used_memory_peak_human || dash) + ' / ' +
            (inst.binary || dash));
        d.desc.updateValue(inst.description || dash);
    },

    initComponent: function() {
        var me = this;
        me.curName = null;
        me.chartComps = {};

        var mkChart = function(m) {
            // come i pannelli proxmoxRRDChart del Sommario: titolo semplice
            // e tool 'minus' = Undo Zoom, abilitato SOLO dopo uno zoom
            var chart = Ext.create('PVE.redis.SparkChart', {
                metric: m.series[0].field,
                series: m.series,
                chartTitle: m.title,
                color: m.series[0].color,
                unit: m.unit || '',
                powerOfTwo: !!m.powerOfTwo,
            });
            var host = Ext.create('Ext.panel.Panel', {
                layout: 'fit',
                title: m.title,
                // come i pannelli RRDChart del Sommario: altezza fissa 360
                // (il canvas altrimenti, con height:100%, gonfierebbe il
                // pannello alla sua dimensione naturale nel layout a colonne)
                height: 360,
                minHeight: 360,
                items: [chart],
            });
            // addTool NON restituisce il tool e lookupReference non registra
            // i tool dell'header: si recupera dall'header per tipo
            host.addTool({
                type: 'minus',
                disabled: true,
                tooltip: gettext('Undo Zoom'),
                handler: function() { chart.resetZoom(); },
            });
            var findUndo = function() {
                var hdr = host.getHeader();
                if (!hdr) { return null; }
                var tools = hdr.getTools();
                for (var i = 0; i < tools.length; i++) {
                    if (tools[i].type === 'minus') { return tools[i]; }
                }
                return null;
            };
            var wireUndo = function() {
                var t = findUndo();
                if (t) { chart.setUndoTool(t); }
            };
            wireUndo();
            chart.on('afterrender', wireUndo);
            me.chartComps[m.id] = chart;
            return host;
        };

        // Riepilogo IDENTICO a PVE.node.StatusView del Sommario: layout a
        // tabella 2 colonne con rowspan sul Ritardo IO, spacer, righe di
        // dettaglio a larghezza piena, larghezza 770 e padding nativi
        me.widgets = {};
        me.detWidgets = {};
        var mkInfo = function(id, title, iconCls, bar, cfg) {
            var wgt = Ext.widget(Ext.apply({
                xtype: 'pmxInfoWidget',
                itemId: id,
                title: title,
                iconCls: iconCls,
                printBar: !!bar,
                warningThreshold: 0.9,
                criticalThreshold: 0.975,
            }, cfg || {}));
            me.widgets[id] = wgt;
            // per il Ritardo IO: riga supplementare sotto la barra con i
            // µs, allineata a destra come la percentuale
            if (id === 'wait') {
                wgt.add({
                    xtype: 'component',
                    itemId: 'sub',
                    data: { text: '' },
                    tpl: '<div class="right-aligned">{text}</div>',
                });
            }
            return wgt;
        };
        var mkDet = function(id, title) {
            var wgt = Ext.widget({
                xtype: 'pmxInfoWidget',
                itemId: id,
                title: title,
                printBar: false,
            });
            me.detWidgets[id] = wgt;
            return wgt;
        };
        me.summaryPanel = Ext.create('Ext.panel.Panel', {
            title: gettext('Redis'),
            width: 770,
            // stessa altezza dei pannelli grafico (360): il contenuto è
            // organizzato su 2 colonne come PVE.node.StatusView
            height: 360,
            bodyPadding: '15 5 15 5',
            layout: { type: 'table', columns: 2,
                      tableAttrs: { style: { width: '100%' } } },
            defaults: { xtype: 'pmxInfoWidget', padding: '0 10 5 10' },
            items: [
                // come PVE.node.StatusView: cpu | wait(rowspan 2)
                //                              ops  |
                mkInfo('cpu', gettext('Utilizzo CPU'),
                       'fa fa-fw pmx-itype-icon-processor pmx-icon', true),
                // Ritardo IO con barra (latenza media su 1ms) come Utilizzo CPU
                mkInfo('wait', gettext('Ritardo IO'),
                       'fa fa-fw fa-clock-o', true, { rowspan: 2 }),
                mkInfo('ops', gettext('Operazioni/sec'),
                       'fa fa-fw fa-bolt', false),
                { xtype: 'box', colspan: 2, padding: '0 0 20 0' },
                // memory | clients
                mkInfo('memory', gettext('RAM in uso'),
                       'fa fa-fw pmx-itype-icon-memory pmx-icon', true),
                mkInfo('clients', gettext('Client'),
                       'fa fa-fw fa-users', false),
                // rootfs | version
                mkInfo('rootfs', gettext('Spazio su disco'),
                       'fa fa-fw fa-hdd-o', true),
                mkInfo('version', gettext('Versione Redis'),
                       'fa fa-fw fa-info-circle', false),
                { xtype: 'box', colspan: 2, padding: '0 0 20 0' },
                // dettagli su 2 colonne (stesse info, righe affiancate)
                mkDet('status', gettext('Stato')),
                mkDet('net', gettext('Host : porta')),
                mkDet('prof', gettext('Profilo / Ruolo')),
                mkDet('aof', gettext('AOF / Clienti bloccati')),
                mkDet('conns', gettext('Connessioni totali')),
                mkDet('cmds', gettext('Comandi processati')),
                mkDet('hits', gettext('Chiavi Hit / Miss')),
                mkDet('keys', gettext('Chiavi scadute / Evitate')),
                mkDet('peak', gettext('Picco memoria / Binario')),
                mkDet('desc', gettext('Descrizione')),
            ],
        });

        // container a colonne come il Sommario nativo (pveNodeSummary):
        // pannelli AFFIANCATI quando la larghezza lo consente (fattore
        // calcolato da Proxmox.Utils.updateColumnWidth, soglia 1400px),
        // impilati quando lo spazio diminuisce
        me.itemcontainer = Ext.create('Ext.container.Container', {
            itemId: 'itemcontainer',
            layout: { type: 'column' },
            minWidth: 700,
            defaults: { minHeight: 360, padding: 5, columnWidth: 1 },
            items: [me.summaryPanel].concat(me.metrics.map(mkChart)),
            listeners: {
                resize: function(panel) {
                    Proxmox.Utils.updateColumns(panel);
                },
            },
        });

        me.instCombo = Ext.create('Ext.form.field.ComboBox', {
            width: 220,
            queryMode: 'local', displayField: 'name', valueField: 'name',
            editable: false,
            store: Ext.create('Ext.data.Store', { fields: ['name'] }),
            listeners: {
                change: function(c, v) {
                    me.curName = v || null;
                    me.loadCharts();
                    me.loadSummary();
                },
            },
        });
        me.tfBtn = Ext.create('Ext.button.Segmented', {
            items: [
                { text: gettext('Ora'), value: 'hour' },
                { text: gettext('Giorno'), value: 'day', pressed: true },
                { text: gettext('Settimana'), value: 'week' },
                { text: gettext('Mese'), value: 'month' },
            ],
            listeners: {
                toggle: function(seg, btn, pressed) {
                    if (pressed) { me.loadCharts(); }
                },
            },
        });
        me.tbar = [
            { xtype: 'tbtext', text: gettext('Istanza') + ':' },
            me.instCombo,
            '-',
            me.tfBtn,
        ];

        me.items = [me.itemcontainer];
        me.callParent();

        // come pveNodeSummary: il fattore di colonne segue lo stato utente
        // 'summarycolumns' e il resize del container
        var sp = Ext.state.Manager.getProvider();
        me.mon(sp, 'statechange', function(provider, key) {
            if (key !== 'summarycolumns') { return; }
            Proxmox.Utils.updateColumns(me.itemcontainer);
        });

        me.reloadInstances = function() {
            if (me.destroyed || !me.instCombo || me.instCombo.destroyed) {
                return;
            }
            PVE.redis.API.q('/instances').then(function(list) {
                if (me.destroyed || !me.instCombo ||
                    me.instCombo.destroyed) { return; }
                var store = me.instCombo.getStore();
                var names = list.map(function(i) { return { name: i.name }; });
                store.loadData(names);
                if (me.curName &&
                    !store.findRecord('name', me.curName, 0, false, true,
                                      true)) {
                    me.curName = null;
                }
                if (!me.curName && store.count() > 0) {
                    me.instCombo.setValue(store.first().get('name'));
                }
            }).catch(function() {});
        };
        me.reloadInstances = me.reloadInstances.bind(me);
        PVE.redis.API.bus.on('refresh', me.reloadInstances, me);
        PVE.redis.API.bus.on('instanceschanged', me.reloadInstances, me);
        me.on('destroy', function() {
            try {
                PVE.redis.API.bus.un('refresh', me.reloadInstances, me);
                PVE.redis.API.bus.un('instanceschanged', me.reloadInstances,
                                     me);
                if (me._taskSummary) { Ext.TaskManager.stop(me._taskSummary); }
                if (me._taskCharts) { Ext.TaskManager.stop(me._taskCharts); }
            } catch (e) { /* mai interrompere la distruzione */ }
        });
        me.reloadInstances();
        // cadenza come PVE: barre/riepilogo ogni 5 s (statusStore del
        // nodo), grafici ogni 30 s (RRDStore)
        me._taskSummary = Ext.TaskManager.start({
            run: function() {
                // Guardia anti-sovrapposizione (equivalente del backoff di
                // Proxmox.data.UpdateStore): con Ext.TaskManager a intervallo
                // fisso una risposta lenta accumula chiamate concorrenti.
                if (me.destroyed || me._summaryBusy) { return; }
                me._summaryBusy = true;
                try { me.loadSummary(); } finally { me._summaryBusy = false; }
            },
            interval: 5000,
        });
        me._taskCharts = Ext.TaskManager.start({
            run: function() {
                if (me.destroyed || me._chartsBusy) { return; }
                me._chartsBusy = true;
                try { me.loadCharts(); } finally { me._chartsBusy = false; }
            },
            interval: 30000,
        });
    },

    loadSummary: function() {
        var me = this;
        if (!me.curName) {
            me.summaryPanel.setTitle(gettext('Redis'));
            var w0 = me.widgets, d0 = me.detWidgets;
            w0.cpu.updateValue(gettext('N/D'));
            w0.memory.updateValue(gettext('N/D'));
            w0.wait.updateValue(gettext('N/D'), 0);
            var w0sub = w0.wait.getComponent('sub');
            if (w0sub) { w0sub.update({ text: '' }); }
            w0.rootfs.updateValue(gettext('N/D'));
            w0.ops.updateValue(gettext('N/D'));
            w0.clients.updateValue(gettext('N/D'));
            w0.version.updateValue(gettext('N/D'));
            var v0lab = w0.version.getComponent('label');
            if (v0lab) {
                v0lab.update(Ext.apply(v0lab.data,
                    { iconCls: 'fa fa-fw fa-info-circle' }));
            }
            Object.keys(d0).forEach(function(k) {
                d0[k].updateValue('\u2013');
            });
            return;
        }
        Promise.all([
            PVE.redis.API.q('/instances/' + encodeURIComponent(me.curName)),
            // stato aggiornamenti apt (spunta/avviso sul widget versione)
            PVE.redis.API.q('/updates/redis').catch(function() { return null; }),
        ]).then(function(res) {
                var inst = res[0];
                var live = inst.live || {};
                var cpuChart = me.chartComps.cpu;
                // barra CPU in tempo reale dal processo (come lo status
                // PVE), fallback sull'ultimo punto del grafico
                var cpu = (live.cpu !== null && live.cpu !== undefined)
                    ? live.cpu
                    : (cpuChart ? cpuChart.lastValue('cpu') : null);
                me.summaryPanel.setTitle(
                    me.curName + ' (' + gettext('Uptime') + ': ' +
                    me.fmtUptime(live.uptime_seconds) + ')');
                me.updateSummary(inst, live, cpu, res[1]);
            }).catch(function() {});
    },

    loadCharts: function() {
        var me = this;
        var tf = me.tfBtn ? (me.tfBtn.getValue() || 'day') : 'day';
        var ps = me.metrics.map(function(m) {
            var chart = me.chartComps[m.id];
            if (chart && chart.loadSeries) {
                return chart.loadSeries(me.curName, tf).catch(function() {});
            }
            return Promise.resolve();
        });
        // aggiorna il riepilogo SOLO dopo i grafici (CPU dall'ultimo punto)
        Promise.all(ps).then(function() {
            me.loadSummary();
        });
    },
});

// palette semantica misurata dal tema PVE dark (theme-proxmox-dark.css:
// green #6fcf6f, warning #ffae0b, critico #ce3c3c, neutro #bfbfbf) +
// stile della riga dettagli (tipografia del tema)
if (!window._prmSummaryCss) {
    window._prmSummaryCss = true;
    Ext.util.CSS.createStyleSheet(
        '.prm-ok { color: #21bf4b; }' +
        '.prm-warn { color: #fc0; }' +
        '.prm-err { color: #ff6c59; }' +
        '.prm-off { color: #cfcfcf; }' +
        '.prm-info { color: #3892d4; }' +
        '.pve-redis-menu-icon { background-image: url(data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAADAAAAAwCAYAAABXAvmHAAAACXBIWXMAAAsTAAALEwEAmpwYAAAG1UlEQVR4nO1Za2wUVRReNRqNCUT9Afbe3e0+S9/b3ZndWYsUATU++GFCQkIiCYkgUQPEoGA0gehfo4EYFZBISSSiYkRgtqUthUJLhYpQayv03c5uW+gDS6GFPo45t911uzt3ZoVKielJbvpj5977fed+3zl3pgbDTMzETMxEbDTn5T0c8gtrgn6xMigJg0FJ6FX84gFFEpYY7uVo9HhmB/3C+qAkBoN+EdSHcAHJIUnDvRIdXq9FkYRtil8cCOb6ILQglwP+n6H4hc6gX9yqiOIT0wY8KHnciiTuVSRhOBrc4PFSGPh2H3StWA6hJQuh9/3NcC3/a3UykjiEa4R8vtS7AhoMhvtQy0FJOMTLbu+WDyASIyPsT/+uHTonIo4G/WKRIglL/xPgNWlpD7VL3pWKX/hDDUBoUR70fbgFhs78AjA6CrExrLTDX9s/hY7nFunKKyiJ53CvKo/nwTsG3u31zmLG9AuK3sYol67ly+DK2tXQs/kdGG5qZOAHK05B/+5dcPWTj6Fn00YIPe2PzT4okqBGJIQ+aZOkx/818A6fLzlizIkFO5e+CFfeeJ1punv9W9C17BVNQkhkbHAQOp5frPp7q88Dv6WnQkmyGb6hFApsVqgXXPHyksSBdp9ntyKKTl3goadEIegX9iuSMMIWyPVB30db4Vb9pThZRKTx2XYI5alXnp63N8Rl+2JOFlQ4HRCgNDL2Ugp7KIV8SuFAshmqMlJViAhw0Z1dzgXf7M0piJ3Uv+MLSCSu/3xQV9v1HhfLdjTwQAyBPVFEjqc449ZoFnOAS6DF54mXwWurWJa1YqSzE7rXvalvTpSNd0I25slE8ieA7zMa4ZjTAS2iJ05uv6bNg6MmE59AqSUZarMz4wyFput5dyMMfL8fhipPw626Ohg6ewau//Qj9Ly3CUIL5+sCxzWin8M9/nRlQrnDBkUmExy2WqDalRE3r0nIgTPznFBgNEbIcgmEH8DsYJbafCqVQWd0PLsILq96lRm9/6udcKOkmBHGU0yohPrHR4PggsqUycDZIOQml4BM6XD0w0eNRjibmgItoltzM6xIeCKjvb3qGhsbY8/ogVb8IjuVEzarqk8mCJzknwAhDWqTMAvlDjvUu7O5m3e+/ALL+GhfPImBAz9oA5dEqMnKgGOWZC5wmZCaAkpXfGcwPMAlcHjuXHOA0p0BQoZ4C5VZLVCbnaHeeFDrC3KZfG7+Xj1u8GAQQovzuIY+l57KPMDb7wTu58qEdp/Q1+jJ/rxW6/LXJkmkTRK2NQvuG+eY42P0FzWwHF7ISIN2DhFWwdauhsurVsYbU3QzaRbG6js6UTYr1Lky4+a2iO4hLoEWr7s/+uE2SWAgizUyVBj2idd9+8akk4Fjo1OXmgDVmen8KlTHmdgeJhJTuyf7hEJligMaPa64TWv1jEkpnEKPxcyN3h+Bh5sgl0ABpXDSbmOVgJfFmqx0KE3mmw0HmrHcboNTdhtrPFzSdBx4Awc4zyNcAtEPHbdaWGXglTvUJxpMi4jWwNNqEnJU12/W8IhM6TUuAZnSgdgJqH/MQpvKNQPHJY+LZTER0Cgz7Ko8vzToeYSQPpmQDXwChOzjmtVkZJs3iepZQxlgVtU2x7mYUZQEr3mVaXik0GS8VWa15BdZrbO54CM+MJufKbaYz2vpFpvaJU5TQ1lgCa5w2KHS6WDmUzu9RJpXkcnErjThUt0kuntqszM3ccG3+MTVik/oxYcbBX5GIz6xjPuE19S0XmKKzHxzl5jHe4zauq0+zxiXAP4YZyivftNJ5PKXSPMqSTazE+MlBE+9zG7jVyHUuJpOw5lDaWgBwM5dlZrC/IDH3up1M31XOO1Merx5pewk1YGjR2L7CJdAuFJgJWjklLhEunOio4xzXdDxyKgmgeih1dQS6c63A7xVzyOEKFoErqgeMb4taWgzke4cuS7wqpeo7RF8V5Ep3XskKYn/ZUImZJlMSJNWWeM1NabVbPXufNpp50qyQb95DcmUflloMlkMicQWg+F+OSlpqUxIFbcXGI1sU95VAJtdnSsL8HLII4vSPGm3cU8LbwUypdtkQmhCwFUllZS0RKa0XK+p8a6/PGPqyK0fgQdMpicNUxWy0ThfpvSQTOkYb2Oty1/Y8FrNK4D+I2TrYZPpsSkDHkeEkCw0UuzLf/TAqoRmRNOfz0iD0w67Zu+QKe1C4LLdPstwtwINNaHPwTvoAy0BQtZ/R+kjhumKYotlDsseIVcTBk5Ig0zImin5dD5VgceP2QwQ0qEBvPoIISs1P4tMdxTOmfNogJB1AUorA5Relyntlgk5GCDkJfzPznTjm4mZ+D/G3wvrSQ8eyt0AAAAAAElFTkSuQmCC)!important; background-size: 16px 16px !important; background-repeat: no-repeat !important; background-position: center center !important; }', 'prm-summary-css');
}

// ---------------------------------------------------------------------------
// Card: Istanze (griglia + dettagli)
// ---------------------------------------------------------------------------
Ext.define('PVE.redis.CardInstances', {
    extend: 'Ext.panel.Panel',
    alias: 'widget.prmInstancesCard',

    layout: 'border',
    border: false,

    initComponent: function() {
        var me = this;
        me.grid = Ext.createWidget('prmInstancesGrid', {
            region: 'center',
            listeners: {
                selectionchange: function(g, recs) {
                    me.showDetails(recs && recs.length ? recs[0] : null);
                },
            },
        });
        me.detail = Ext.create('Ext.form.Panel', {
            region: 'south',
            height: 250,
            split: true,
            title: gettext('Dettagli istanza'),
            iconCls: 'fa fa-info-circle',
            bodyPadding: 8,
            layout: 'column',
            items: [
                { xtype: 'displayfield', fieldLabel: gettext('Nome'),
                  itemId: 'd-name', columnWidth: 0.33, labelWidth: 110 },
                { xtype: 'displayfield', fieldLabel: gettext('Stato'),
                  itemId: 'd-status', columnWidth: 0.33, labelWidth: 110 },
                { xtype: 'displayfield', fieldLabel: gettext('Porta / Bind'),
                  itemId: 'd-net', columnWidth: 0.33, labelWidth: 110 },
                { xtype: 'displayfield', fieldLabel: gettext('Bind guest'),
                  itemId: 'd-gbind', columnWidth: 0.33, labelWidth: 110 },
                { xtype: 'displayfield', fieldLabel: gettext('Versione'),
                  itemId: 'd-ver', columnWidth: 0.33, labelWidth: 110 },
                { xtype: 'displayfield', fieldLabel: gettext('Uptime'),
                  itemId: 'd-up', columnWidth: 0.33, labelWidth: 110 },
                { xtype: 'displayfield', fieldLabel: gettext('Memoria'),
                  itemId: 'd-mem', columnWidth: 0.33, labelWidth: 110 },
                { xtype: 'displayfield', fieldLabel: gettext('Limite Redis'),
                  itemId: 'd-maxmem', columnWidth: 0.33, labelWidth: 110 },
                { xtype: 'displayfield', fieldLabel: gettext('Limite unit'),
                  itemId: 'd-unitmem', columnWidth: 0.33, labelWidth: 110 },
                { xtype: 'displayfield', fieldLabel: gettext('Unit systemd'),
                  itemId: 'd-unit', columnWidth: 0.33, labelWidth: 110 },
                { xtype: 'displayfield', fieldLabel: gettext('Profilo'),
                  itemId: 'd-prof', columnWidth: 0.33, labelWidth: 110 },
                { xtype: 'displayfield', fieldLabel: gettext('Persistenza'),
                  itemId: 'd-pers', columnWidth: 0.66, labelWidth: 110 },
                { xtype: 'displayfield', fieldLabel: gettext('Firewall / sicurezza'),
                  itemId: 'd-fw', columnWidth: 0.66, labelWidth: 110 },
                { xtype: 'displayfield', fieldLabel: gettext('Descrizione'),
                  itemId: 'd-desc', columnWidth: 0.66, labelWidth: 110 },
                { xtype: 'box', itemId: 'd-memwarn', columnWidth: 1,
                  style: 'color:#ce3c3c; padding-top:4px;' },
                { xtype: 'box', itemId: 'd-perswarn', columnWidth: 1,
                  style: 'color:#ce3c3c; padding-top:2px;' },
            ],
        });
        me.items = [me.grid, me.detail];
        me.callParent();
        me.detailFields = {};
        me.detail.items.getRange().forEach(function(f) {
            if (f.getItemId) { me.detailFields[f.getItemId()] = f; }
        });
    },

    showDetails: function(rec) {
        var me = this;
        var d = rec ? rec.data : {};
        var lv = d.live || {};
        var set = function(id, v) {
            var f = me.detailFields[id];
            if (f) { f.setValue(v === null || v === undefined ? '-' : v); }
        };
        set('#d-name', d.name);
        set('#d-status',
            PVE.redis.Utils.statusMeta(d.status).text +
            (d.enabled ? ' (' + gettext('abilitata') + ')' : ''));
        set('#d-net', (d.port || '-') + ' / ' + (d.bind || '-'));
        set('#d-gbind', d.guest_bind || '-');
        set('#d-ver', lv.redis_version || d.version || '-');
        var up = lv.uptime_seconds;
        if (up !== undefined && up !== null) {
            var days = Math.floor(up / 86400);
            var hours = Math.floor((up % 86400) / 3600);
            var mins = Math.floor((up % 3600) / 60);
            up = days + 'd ' + hours + 'h ' + mins + 'm';
        }
        set('#d-up', up);
        set('#d-mem', lv.used_memory_human || '-');
        set('#d-maxmem', lv.maxmemory_human || '-');
        // F-004: limiti Redis vs unit systemd, con avviso di incoerenza
        var uMax = lv.unit_memory_max;
        set('#d-unitmem', uMax ? PVE.redis.Utils.fmtBytes(uMax) : '-');
        var mc = lv.memory_consistency;
        var warn = me.detailFields['#d-memwarn'];
        if (warn) {
            if (mc && mc.message) {
                warn.update('\u26a0 ' + Ext.htmlEncode(mc.message));
            } else {
                warn.update('');
            }
        }
        set('#d-unit', 'pveredis-' + (d.name || '') + '.service');
        set('#d-prof', d.profile || '-');
        set('#d-desc', d.description || '-');
        // persistenza: conformità profilo + salute RDB/AOF (endpoint dedicato)
        me.currentName = d.name || null;
        set('#d-pers', '-');
        var persWarn = me.detailFields['#d-perswarn'];
        if (persWarn) { persWarn.update(''); }
        if (!d.name) { return; }
        PVE.redis.API.q('/instances/' + encodeURIComponent(d.name) +
                        '/persistence').then(function(r) {
            if (me.currentName !== d.name) { return; }
            var c = (r && r.conformance) || {};
            var h = (r && r.health) || {};
            var txt = (c.profile || '-') + ' → ' + (c.status || '-');
            if (h.status && h.status !== 'ok') {
                txt += ' — ' + gettext('salute') + ': ' + h.status;
            }
            set('#d-pers', txt);
            if (persWarn) {
                var msgs = [];
                if (c.status === 'drift') {
                    (c.mismatches || []).forEach(function(m) {
                        msgs.push('\u26a0 ' + Ext.htmlEncode(m.message));
                    });
                }
                (h.alerts || []).forEach(function(a) {
                    msgs.push((a.level === 'critical' ? '\u26d4 ' : '\u26a0 ') +
                              a.code + ': ' + Ext.htmlEncode(a.message));
                });
                // Stato firewall dell'istanza (fail-closed): mai dichiarare
                // protetta una connessione con enforcement non verificato
                var fw = PVE.redis.Utils.normalizeFirewall(
                    (r && r.firewall) || null);
                var fm = PVE.redis.Utils.firewallMeta(fw.firewall_status);
                var sec = PVE.redis.Utils.isSecure(fw);
                set('#d-fw', fm.text + ' — ' +
                    (sec ? gettext('protetta') : gettext('NON protetta')));
                if (!sec) {
                    msgs.push('\u26d4 ' + fm.text + ': ' +
                              Ext.htmlEncode(fw.reason ||
                                             gettext('enforcement non dimostrabile')));
                }
                persWarn.update(msgs.join('<br>'));
            }
        }).catch(function() {});
    },
});

// ---------------------------------------------------------------------------
// Card: Configurazione (Standard / Advanced / Expert)
// ---------------------------------------------------------------------------
Ext.define('PVE.redis.CardConfig', {
    extend: 'Ext.panel.Panel',
    alias: 'widget.prmConfigCard',

    layout: 'fit',
    border: false,

    initComponent: function() {
        var me = this;
        me.store = Ext.create('Ext.data.Store', {
            fields: ['name', 'value', 'section', 'type', 'enum', 'description',
                     'hot', 'requires_restart', 'default', 'deprecated',
                     'migration', 'active_value', 'known', 'line'],
        });
        me.instCombo = Ext.create('Ext.form.field.ComboBox', {
            fieldLabel: gettext('Istanza'), labelWidth: 50, width: 260,
            queryMode: 'local', displayField: 'name', valueField: 'name',
            editable: false, store: Ext.create('Ext.data.Store', {
                fields: ['name'], data: [],
            }),
            listeners: { change: function(c, v) {
                if (v) { me.loadConfig(v); }
            } },
        });
        me.searchField = Ext.create('Ext.form.field.Text', {
            width: 200, emptyText: gettext('Cerca direttiva...'),
            listeners: { change: function(f, v) { me.applyFilter(); } },
        });
        me.sectionCombo = Ext.create('Ext.form.field.ComboBox', {
            width: 180, emptyText: gettext('tutte le sezioni'),
            queryMode: 'local', displayField: 'section',
            valueField: 'section', editable: false,
            store: Ext.create('Ext.data.Store', {
                fields: ['section'], data: [],
            }),
            listeners: { change: function() { me.applyFilter(); } },
        });
        me.grid = Ext.create('Ext.grid.Panel', {
            border: false,
            store: me.store,
            columns: [
                { text: gettext('Sezione'), dataIndex: 'section', width: 150 },
                { text: gettext('Direttiva'), dataIndex: 'name', width: 220,
                  renderer: function(v, m, rec) {
                      var html = '<b>' + Ext.htmlEncode(v) + '</b>';
                      if (rec.get('deprecated')) {
                          html += ' <span class="prm-warn" ' +
                              'data-qtip="' +
                              Ext.htmlEncode(rec.get('migration') || '') +
                              '">[deprecata]</span>';
                      }
                      if (!rec.get('known')) {
                          html += ' <span class="prm-off">' +
                              gettext('[personalizzata]') + '</span>';
                      }
                      return html;
                  } },
                { text: gettext('Valore (disco)'), dataIndex: 'value',
                  width: 200,
                  renderer: function(v, m, rec) {
                      if (rec.get('secret')) {
                          return '<span class="prm-warn">\u25CF</span> ' +
                              gettext('configurata (nascosta)');
                      }
                      return Ext.htmlEncode(String(v || ''));
                  } },
                { text: gettext('Attivo'), dataIndex: 'active_value',
                  width: 200,
                  renderer: function(v, m, rec) {
                      if (rec.get('secret')) {
                          return '<span class="prm-warn">\u25CF</span> ' +
                              gettext('configurata (nascosta)');
                      }
                      if (v === null || v === undefined) { return '-'; }
                      return Ext.htmlEncode(String(v));
                  } },
                { text: gettext('Tipo'), dataIndex: 'type', width: 80 },
                { text: gettext('Applicazione'), dataIndex: 'hot', width: 130,
                  renderer: function(v) {
                      return v
                          ? '<span class="prm-ok">' + gettext('a caldo') +
                            '</span>'
                          : '<span class="prm-warn">' +
                            gettext('riavvio') + '</span>';
                  } },
                { text: gettext('Descrizione'), dataIndex: 'description',
                  flex: 1, renderer: function(v) { return v || '-'; } },
            ],
            tbar: [
                me.instCombo,
                me.searchField,
                me.sectionCombo,
                '->',
                { text: gettext('Editor completo'), iconCls: 'fa fa-file-code-o',
                  handler: function() {
                      if (me.cur) { PVE.redis.UI.configEditor(me.cur,
                                                              me.reload); }
                  } },
                { text: gettext('Attivo / disco'), iconCls: 'fa fa-columns',
                  handler: function() {
                      if (me.cur) { PVE.redis.UI.configDiff(me.cur); }
                  } },
                { text: gettext('Cronologia'), iconCls: 'fa fa-history',
                  handler: function() {
                      PVE.redis.UI.historyWindow(me.cur || '', me.reload);
                  } },
                { text: gettext('Aggiorna'), iconCls: 'fa fa-refresh',
                  handler: function() {
                      if (me.cur) { me.loadConfig(me.cur); }
                  } },
            ],
            listeners: {
                itemdblclick: function(g, rec) {
                    if (me.cur) {
                        PVE.redis.UI.editDirective(me.cur, rec.data, me.reload);
                    }
                },
            },
        });
        me.items = [me.grid];
        me.reload = function() { if (me.cur) { me.loadConfig(me.cur); } };
        me.reload = me.reload.bind(me);
        PVE.redis.API.bus.on('refresh', me.refreshCombo, me);
        me.on('destroy', function() {
            PVE.redis.API.bus.un('refresh', me.refreshCombo, me);
        });
        me.callParent();
        me.refreshCombo();
    },

    refreshCombo: function() {
        var me = this;
        PVE.redis.API.q('/instances').then(function(list) {
            if (me.destroyed || !me.instCombo || me.instCombo.destroyed) {
                return;
            }
            var data = list.map(function(i) { return { name: i.name }; });
            var store = me.instCombo.getStore();
            store.loadData(data);
            if (!me.instCombo.getValue() && store.count() > 0) {
                me.instCombo.setValue(store.first().get('name'));
            }
        }).catch(function() {});
    },

    loadConfig: function(name) {
        var me = this;
        me.cur = name;
        PVE.redis.API.q('/instances/' + encodeURIComponent(name) + '/config')
            .then(function(c) {
                if (me.destroyed || !me.sectionCombo ||
                    me.sectionCombo.destroyed) { return; }
                me._all = c.directives || [];
                var sections = Object.keys(c.sections || {}).sort();
                me.sectionCombo.getStore().loadData(
                    sections.map(function(s) { return { section: s }; }));
                me.applyFilter();
            }).catch(function(e) {
                Ext.Msg.alert(gettext('Errore'), e.message);
            });
    },

    applyFilter: function() {
        var me = this;
        var search = (me.searchField.getValue() || '').toLowerCase();
        var section = me.sectionCombo.getValue();
        var rows = (me._all || []).filter(function(d) {
            if (section && d.section !== section) { return false; }
            if (search && (d.name + ' ' + d.value).toLowerCase()
                    .indexOf(search) === -1) { return false; }
            return true;
        });
        me.store.loadData(rows);
    },
});

// ---------------------------------------------------------------------------
// Card: ACL
// ---------------------------------------------------------------------------
Ext.define('PVE.redis.CardAcl', {
    extend: 'Ext.panel.Panel',
    alias: 'widget.prmAclCard',

    layout: 'fit',
    border: false,

    initComponent: function() {
        var me = this;
        me.store = Ext.create('Ext.data.Store', {
            fields: ['name', 'on', 'nopass', 'keys', 'channels', 'commands',
                     'selectors', 'comment', 'created'],
        });
        me.instCombo = Ext.create('Ext.form.field.ComboBox', {
            fieldLabel: gettext('Istanza'), labelWidth: 50, width: 260,
            queryMode: 'local', displayField: 'name', valueField: 'name',
            editable: false, store: Ext.create('Ext.data.Store', {
                fields: ['name'], data: [],
            }),
            listeners: { change: function(c, v) {
                if (v) { me.load(v); }
            } },
        });
        me.grid = Ext.create('Ext.grid.Panel', {
            border: false,
            store: me.store,
            columns: [
                { text: gettext('Utente'), dataIndex: 'name', width: 160 },
                { text: gettext('Stato'), dataIndex: 'on', width: 80,
                  renderer: function(v) {
                      return v === false
                          ? '<span class="prm-off">off</span>'
                          : '<span class="prm-ok">on</span>';
                  } },
                { text: gettext('Auth'), dataIndex: 'nopass', width: 70,
                  renderer: function(v) { return v ? 'nopass' : 'password'; } },
                { text: gettext('Chiavi'), dataIndex: 'keys', width: 200,
                  renderer: function(v) { return PVE.redis.Utils.arr(v); } },
                { text: gettext('Canali'), dataIndex: 'channels', width: 150,
                  renderer: function(v) { return PVE.redis.Utils.arr(v); } },
                { text: gettext('Comandi'), dataIndex: 'commands', width: 240,
                  renderer: function(v) { return v || '-'; } },
                { text: gettext('Commento'), dataIndex: 'comment', flex: 1,
                  renderer: function(v) { return v || '-'; } },
            ],
            tbar: [
                me.instCombo,
                '-',
                { text: gettext('Aggiungi / Modifica'),
                  iconCls: 'fa fa-user-plus',
                  handler: function() {
                      if (!me.cur) { return; }
                      var r = me.grid.getSelection()[0];
                      PVE.redis.UI.aclEditor(me.cur,
                          r ? r.data : null, me.reload);
                  } },
                { text: gettext('Elimina'), iconCls: 'fa fa-user-times',
                  handler: function() {
                      var r = me.grid.getSelection()[0];
                      if (!r) { return; }
                      PVE.redis.API.del('/instances/' +
                          encodeURIComponent(me.cur) + '/acl/users/' +
                          encodeURIComponent(r.get('name'))).then(function() {
                          me.reload();
                      }).catch(function(e) {
                          Ext.Msg.alert(gettext('Errore'), e.message);
                      });
                  } },
                { text: gettext('Applica ACL'), iconCls: 'fa fa-bolt',
                  handler: function() {
                      if (!me.cur) { return; }
                      PVE.redis.API.post('/instances/' +
                          encodeURIComponent(me.cur) + '/acl/apply')
                          .then(function() { me.reload(); })
                          .catch(function(e) {
                              Ext.Msg.alert(gettext('Errore'), e.message);
                          });
                  } },
                '->',
                { text: gettext('Aggiorna'), iconCls: 'fa fa-refresh',
                  handler: function() {
                      if (me.cur) { me.load(me.cur); }
                  } },
            ],
        });
        me.items = [me.grid];
        me.reload = function() { if (me.cur) { me.load(me.cur); } };
        me.reload = me.reload.bind(me);
        PVE.redis.API.bus.on('refresh', me.refreshCombo, me);
        me.on('destroy', function() {
            PVE.redis.API.bus.un('refresh', me.refreshCombo, me);
        });
        me.callParent();
        me.refreshCombo();
    },

    refreshCombo: function() {
        var me = this;
        PVE.redis.API.q('/instances').then(function(list) {
            if (me.destroyed || !me.instCombo || me.instCombo.destroyed) {
                return;
            }
            var store = me.instCombo.getStore();
            store.loadData(
                list.map(function(i) { return { name: i.name }; }));
            if (!me.instCombo.getValue() && store.count() > 0) {
                me.instCombo.setValue(store.first().get('name'));
            }
        }).catch(function() {});
    },

    load: function(name) {
        var me = this;
        me.cur = name;
        PVE.redis.API.q('/instances/' + encodeURIComponent(name) + '/acl')
            .then(function(d) {
                if (me.destroyed || !me.store) { return; }
                me.store.loadData(d.users || []);
            }).catch(function(e) {
                Ext.Msg.alert(gettext('Errore'), e.message);
            });
    },
});

// ---------------------------------------------------------------------------
// Card: Profili
// ---------------------------------------------------------------------------
Ext.define('PVE.redis.CardProfiles', {
    extend: 'Ext.panel.Panel',
    alias: 'widget.prmProfilesCard',

    layout: 'fit',
    border: false,

    initComponent: function() {
        var me = this;
        me.store = Ext.create('Ext.data.Store', {
            fields: ['name', 'description', 'directives'],
        });
        me.grid = Ext.create('Ext.grid.Panel', {
            border: false,
            store: me.store,
            columns: [
                { text: gettext('Profilo'), dataIndex: 'name', width: 180,
                  renderer: function(v) {
                      return '<i class="fa fa-clone"></i> ' + Ext.htmlEncode(v);
                  } },
                { text: gettext('Descrizione'), dataIndex: 'description',
                  flex: 1, renderer: function(v) { return v || '-'; } },
                { text: gettext('Direttive'), dataIndex: 'directives', width: 90,
                  renderer: function(v) { return Object.keys(v || {}).length; } },
            ],
            tbar: [
                { text: gettext('Crea'), iconCls: 'fa fa-plus-circle',
                  handler: function() { me.create(); } },
                { text: gettext('Duplica'), iconCls: 'fa fa-copy',
                  handler: function() {
                      var r = me.grid.getSelection()[0];
                      if (!r) { return; }
                      Ext.Msg.prompt(gettext('Duplica profilo'),
                          gettext('Nome del nuovo profilo:'),
                          function(btn, text) {
                              if (btn !== 'ok' || !text) { return; }
                              PVE.redis.API.post('/profiles/' +
                                  encodeURIComponent(r.get('name')) +
                                  '/duplicate', { name: text })
                                  .then(function() { me.reload(); })
                                  .catch(function(e) {
                                      Ext.Msg.alert(gettext('Errore'),
                                                    e.message);
                                  });
                          });
                  } },
                { text: gettext('Esporta'), iconCls: 'fa fa-download',
                  handler: function() {
                      var r = me.grid.getSelection()[0];
                      if (!r) { return; }
                      PVE.redis.API.q('/profiles/' +
                          encodeURIComponent(r.get('name')) + '/export')
                          .then(function(d) {
                              var w = Ext.create('Ext.window.Window', {
                                  title: gettext('Esporta profilo'),
                                  modal: true, width: 700, height: 500,
                                  layout: 'fit',
                                  items: [{ xtype: 'textarea', readOnly: true,
                                            value: JSON.stringify(d.profile,
                                                                  null, 2),
                                            fieldStyle: 'font-family: ' +
                                                'monospace;' }],
                                  buttons: [{ text: gettext('Chiudi'),
                                              handler: function() {
                                                  w.close();
                                              } }],
                              });
                              w.show();
                          }).catch(function(e) {
                              Ext.Msg.alert(gettext('Errore'), e.message);
                          });
                  } },
                { text: gettext('Importa'), iconCls: 'fa fa-upload',
                  handler: function() {
                      var w = Ext.create('Ext.window.Window', {
                          title: gettext('Importa profilo'),
                          modal: true, width: 700, height: 500, layout: 'fit',
                          items: [{ xtype: 'textarea', itemId: 'txt',
                                    fieldStyle: 'font-family: monospace;' }],
                          buttons: [
                              { text: gettext('Importa'), handler: function() {
                                  PVE.redis.API.post('/profiles/import',
                                      { profile: w.down('#txt').getValue() })
                                      .then(function() {
                                          w.close();
                                          me.reload();
                                      }).catch(function(e) {
                                          Ext.Msg.alert(gettext('Errore'),
                                                        e.message);
                                      });
                              } },
                              { text: gettext('Annulla'),
                                handler: function() { w.close(); } },
                          ],
                      });
                      w.show();
                  } },
                { text: gettext('Confronta'), iconCls: 'fa fa-columns',
                  handler: function() { me.compare(); } },
                { text: gettext('Assegna a istanza'),
                  iconCls: 'fa fa-magic', handler: function() { me.assign(); } },
                { text: gettext('Elimina'), iconCls: 'fa fa-trash-o',
                  handler: function() {
                      var r = me.grid.getSelection()[0];
                      if (!r) { return; }
                      PVE.redis.API.del('/profiles/' +
                          encodeURIComponent(r.get('name')))
                          .then(function() { me.reload(); })
                          .catch(function(e) {
                              Ext.Msg.alert(gettext('Errore'), e.message);
                          });
                  } },
                '->',
                { text: gettext('Aggiorna'), iconCls: 'fa fa-refresh',
                  handler: me.reload },
            ],
        });
        me.items = [me.grid];
        me.reload = me.reload.bind(me);
        PVE.redis.API.bus.on('refresh', me.reload, me);
        me.on('destroy', function() {
            PVE.redis.API.bus.un('refresh', me.reload, me);
        });
        me.callParent();
        me.reload();
    },

    reload: function() {
        var me = this;
        PVE.redis.API.q('/profiles').then(function(p) {
            var data = Object.keys(p || {}).map(function(k) {
                var pr = p[k];
                return { name: k, description: pr.description || '',
                         directives: pr.directives || {} };
            });
            me.store.loadData(data);
        }).catch(function(e) {
            Ext.Msg.alert(gettext('Errore'), e.message);
        });
    },

    create: function() {
        var me = this;
        var w = Ext.create('Ext.window.Window', {
            title: gettext('Crea profilo'),
            modal: true, width: 560, layout: 'fit',
            items: [{
                xtype: 'form',
                bodyPadding: 10,
                defaults: { labelWidth: 140, anchor: '100%' },
                items: [
                    { xtype: 'textfield', name: 'name', fieldLabel:
                      gettext('Nome'), allowBlank: false },
                    { xtype: 'textfield', name: 'description', fieldLabel:
                      gettext('Descrizione') },
                    { xtype: 'textarea', name: 'directives', fieldLabel:
                      gettext('Direttive (JSON)'), height: 160,
                      emptyText: '{"maxmemory": "1gb", "save": "900 1"}' },
                ],
            }],
            buttons: [
                { text: gettext('Crea'), handler: function() {
                    var f = w.down('form').getForm();
                    if (!f.isValid()) { return; }
                    var v = f.getValues();
                    var body = {
                        name: v.name,
                        description: v.description || '',
                        directives: PVE.redis.Utils.parseJSONField(
                            v.directives, {}),
                    };
                    PVE.redis.API.post('/profiles', body).then(function() {
                        w.close();
                        me.reload();
                    }).catch(function(e) {
                        Ext.Msg.alert(gettext('Errore'), e.message);
                    });
                } },
                { text: gettext('Annulla'), handler: function() { w.close(); } },
            ],
        });
        w.show();
    },

    compare: function() {
        var me = this;
        var names = me.store.getRange().map(function(r) {
            return r.get('name');
        });
        var w = Ext.create('Ext.window.Window', {
            title: gettext('Confronta profili'),
            modal: true, width: 800, height: 520, layout: 'fit',
            items: [{
                xtype: 'grid',
                itemId: 'grid',
                store: Ext.create('Ext.data.Store', {
                    fields: ['directive', 'a', 'b'],
                }),
                columns: [
                    { text: gettext('Direttiva'), dataIndex: 'directive',
                      width: 220 },
                    { text: 'A', dataIndex: 'a', width: 240 },
                    { text: 'B', dataIndex: 'b', width: 240 },
                ],
            }],
            tbar: [
                { xtype: 'combo', itemId: 'a', fieldLabel: 'A', labelWidth: 20,
                  width: 220, store: names, editable: false },
                { xtype: 'combo', itemId: 'b', fieldLabel: 'B', labelWidth: 20,
                  width: 220, store: names, editable: false },
                { text: gettext('Confronta'), handler: function() {
                    var a = w.down('#a').getValue();
                    var b = w.down('#b').getValue();
                    if (!a || !b) { return; }
                    PVE.redis.API.q('/profiles/compare?a=' +
                        encodeURIComponent(a) + '&b=' + encodeURIComponent(b))
                        .then(function(d) {
                            if (w.destroyed) { return; }
                            var g = w.down('#grid');
                            if (!g || g.destroyed) { return; }
                            var rows = [];
                            (d.added || []).forEach(function(x) {
                                rows.push({ directive: x.name, a: '-',
                                            b: x.b });
                            });
                            (d.removed || []).forEach(function(x) {
                                rows.push({ directive: x.name, a: x.a,
                                            b: '-' });
                            });
                            (d.changed || []).forEach(function(x) {
                                rows.push({ directive: x.name, a: x.a,
                                            b: x.b });
                            });
                            g.getStore().loadData(rows);
                        }).catch(function(e) {
                            Ext.Msg.alert(gettext('Errore'), e.message);
                        });
                } },
            ],
            buttons: [{ text: gettext('Chiudi'),
                        handler: function() { w.close(); } }],
        });
        w.show();
    },

    assign: function() {
        var me = this;
        var r = me.grid.getSelection()[0];
        if (!r) {
            Ext.Msg.alert(gettext('Errore'),
                          gettext('selezionare un profilo'));
            return;
        }
        var w = Ext.create('Ext.window.Window', {
            title: gettext('Assegna profilo') + ' ' + r.get('name'),
            modal: true, width: 480, layout: 'fit',
            items: [{
                xtype: 'form',
                bodyPadding: 10,
                defaults: { labelWidth: 140, anchor: '100%' },
                items: [
                    { xtype: 'combo', name: 'instance', fieldLabel:
                      gettext('Istanza'), store: Ext.create('Ext.data.Store', {
                          fields: ['name'], data: [],
                      }), displayField: 'name', valueField: 'name',
                      editable: false, forceSelection: true, allowBlank: false },
                    { xtype: 'combo', name: 'mode', fieldLabel:
                      gettext('Modalità'), value: 'conflict',
                      store: [['conflict', gettext('non sovrascrivere '
                                                   + 'personalizzazioni')],
                              ['overwrite', gettext('il profilo vince')],
                              ['skip', gettext('vince la config attuale')]],
                      editable: false },
                ],
            }],
            buttons: [
                { text: gettext('Anteprima e applica'), handler: function() {
                    var f = w.down('form').getForm();
                    if (!f.isValid()) { return; }
                    var v = f.getValues();
                    PVE.redis.API.post('/profiles/' +
                        encodeURIComponent(r.get('name')) + '/apply-preview',
                        { instance: v.instance, mode: v.mode }).then(function(p) {
                        PVE.redis.Utils.confirm(gettext('Conferma'),
                            gettext('Applicare il profilo creando una modifica '
                                    + 'in staging?'),
                            function(btn) {
                                if (btn !== 'yes') { return; }
                                PVE.redis.API.post('/instances/' +
                                    encodeURIComponent(v.instance) +
                                    '/profiles/apply',
                                    { profile: r.get('name'),
                                      mode: v.mode }).then(function(ch) {
                                    w.close();
                                    PVE.redis.UI.changeDetail(ch.id, null);
                                }).catch(function(e) {
                                    Ext.Msg.alert(gettext('Errore'),
                                                  e.message);
                                });
                            });
                    }).catch(function(e) {
                        Ext.Msg.alert(gettext('Errore'), e.message);
                    });
                } },
                { text: gettext('Annulla'), handler: function() { w.close(); } },
            ],
        });
        PVE.redis.API.q('/instances').then(function(list) {
            var combo = w.down('combo[name=instance]');
            if (!combo || combo.destroyed) { return; }
            combo.getStore().loadData(
                list.map(function(i) { return { name: i.name }; }));
        }).catch(function() {});
        w.show();
    },
});

// ---------------------------------------------------------------------------
// Card: Workload PVE
// ---------------------------------------------------------------------------
Ext.define('PVE.redis.CardWorkloads', {
    extend: 'Ext.panel.Panel',
    alias: 'widget.prmWorkloadsCard',

    layout: 'fit',
    border: false,

    initComponent: function() {
        var me = this;
        me.store = Ext.create('Ext.data.Store', {
            fields: ['vmid', 'type', 'name', 'status', 'node', 'binding'],
        });
        // Banner stato enforcement firewall (CONFIGURED/ENFORCED/BLOCKED)
        me.fwBanner = Ext.create('Ext.Component', {
            dock: 'top',
            padding: '4 8',
            style: 'font-size: 12px;',
            html: gettext('Stato firewall: verifica in corso...'),
        });
        me.grid = Ext.create('Ext.grid.Panel', {
            border: false,
            store: me.store,
            dockedItems: [me.fwBanner],
            columns: [
                { text: gettext('VMID'), dataIndex: 'vmid', width: 80 },
                { text: gettext('Tipo'), dataIndex: 'type', width: 70 },
                { text: gettext('Nome'), dataIndex: 'name', width: 160,
                  renderer: function(v) { return v || '-'; } },
                { text: gettext('Stato'), dataIndex: 'status', width: 80,
                  renderer: PVE.redis.Utils.statusRenderer },
                { text: gettext('Nodo'), dataIndex: 'node', width: 90 },
                { text: gettext('Istanza Redis'), dataIndex: 'binding',
                  width: 120,
                  renderer: function(v) { return (v && v.instance) || '-'; } },
                { text: gettext('Utente ACL'), dataIndex: 'binding', width: 110,
                  renderer: function(v) { return (v && v.username) || '-'; } },
                { text: gettext('Permessi'), dataIndex: 'binding', width: 100,
                  renderer: function(v) {
                      if (!v) { return '-'; }
                      var p = v.perms || 'custom';
                      return p + (v.revoked ? ' (' + gettext('revocato') + ')' : '');
                  } },
                { text: gettext('Chiavi'), dataIndex: 'binding', width: 180,
                  renderer: function(v) {
                      return PVE.redis.Utils.arr(v && v.keys);
                  } },
                { text: gettext('Policy rete'), dataIndex: 'binding', width: 100,
                  renderer: function(v) {
                      return (v && v.net_policy) || '-';
                  } },
                { text: gettext('Sicurezza'), dataIndex: 'binding', width: 130,
                  renderer: function(v, meta, rec) {
                      if (!v) { return '-'; }
                      var d = rec && rec.data ? rec.data : {};
                      var fw = d.firewall_status || d.firewall;
                      var okSec = PVE.redis.Utils.isSecure(d);
                      var lab = fw
                          ? PVE.redis.Utils.firewallMeta(fw).text
                          : gettext('NON protetta');
                      return '<span class="' + (okSec ? 'prm-ok' :
                               'prm-err') + '">' +
                          (okSec ? '\u2714 ' : '\u26D4 ') +
                          Ext.htmlEncode(lab) + '</span>';
                  } },
            ],
            tbar: [
                { text: gettext('Configura'), iconCls: 'fa fa-cogs',
                  handler: function() {
                      var r = me.grid.getSelection()[0];
                      if (r) { PVE.redis.UI.workloadEditor(r.data,
                                                          me.reload); }
                  } },
                { text: gettext('Revoca / Ripristina'), iconCls: 'fa fa-ban',
                  handler: function() {
                      var r = me.grid.getSelection()[0];
                      if (!r || !r.get('binding')) { return; }
                      var revoked = r.get('binding').revoked;
                      var ep = revoked ? '/restore' : '/revoke';
                      PVE.redis.API.post('/workloads/' + r.get('vmid') + ep)
                          .then(function() { me.reload(); })
                          .catch(function(e) {
                              Ext.Msg.alert(gettext('Errore'), e.message);
                          });
                  } },
                { text: gettext('Testa connessione'), iconCls: 'fa fa-plug',
                  handler: function() {
                      var r = me.grid.getSelection()[0];
                      if (!r || !r.get('binding')) { return; }
                      PVE.redis.API.post('/workloads/' + r.get('vmid') + '/check')
                          .then(function(d) {
                              Ext.Msg.alert(gettext('Test di connessione'),
                                  JSON.stringify(d, null, 2));
                          }).catch(function(e) {
                              Ext.Msg.alert(gettext('Errore'), e.message);
                          });
                  } },
                { text: gettext('Stato'), iconCls: 'fa fa-info-circle',
                  handler: function() {
                      var r = me.grid.getSelection()[0];
                      if (!r || !r.get('binding')) { return; }
                      PVE.redis.API.q('/workloads/' + r.get('vmid'))
                          .then(function(d) {
                              Ext.Msg.alert(gettext('Stato workload'),
                                  JSON.stringify(d, null, 2));
                          }).catch(function(e) {
                              Ext.Msg.alert(gettext('Errore'), e.message);
                          });
                  } },
                { text: gettext('Rimuovi binding'), iconCls: 'fa fa-unlink',
                  handler: function() {
                      var r = me.grid.getSelection()[0];
                      if (!r) { return; }
                      PVE.redis.API.del('/workloads/' + r.get('vmid'))
                          .then(function() { me.reload(); })
                          .catch(function(e) {
                              Ext.Msg.alert(gettext('Errore'), e.message);
                          });
                  } },
                { text: gettext('Rigenera ACL'), iconCls: 'fa fa-bolt',
                  handler: function() {
                      PVE.redis.API.post('/workloads/regenerate')
                          .then(function() { me.reload(); })
                          .catch(function(e) {
                              Ext.Msg.alert(gettext('Errore'), e.message);
                          });
                  } },
                { text: gettext('Policy di rete'), iconCls: 'fa fa-shield',
                  handler: function() {
                      PVE.redis.API.q('/workloads/network-policy')
                          .then(function(d) {
                              var w = Ext.create('Ext.window.Window', {
                                  title: gettext('Policy di rete'),
                                  modal: true, width: 700, height: 500,
                                  layout: 'fit',
                                  items: [{ xtype: 'textarea', readOnly: true,
                                            value: JSON.stringify(d, null, 2),
                                            fieldStyle: 'font-family: ' +
                                                'monospace;' }],
                                  buttons: [
                                      { text: gettext('Applica'), iconCls: 'fa fa-check',
                                        handler: function() {
                                            PVE.redis.API.post('/workloads/network-policy/apply')
                                                .then(function(r) {
                                                    r = r || [];
                                                    // fallita la richiesta o
                                                    // enforcement non dimostrato
                                                    var notEnforced = r.filter(function(x) {
                                                        return x.applied !== true ||
                                                               x.enforced !== true;
                                                    });
                                                    w.down('textarea').setValue(
                                                        JSON.stringify(r, null, 2));
                                                    // refresh esplicito: nessuno
                                                    // stato di sicurezza obsoleto
                                                    if (me.reload) { me.reload(); }
                                                    if (notEnforced.length) {
                                                        Ext.Msg.alert(gettext('Attenzione'),
                                                            gettext('Policy accettate ma con enforcement NON verificato (fail-closed): ') +
                                                            notEnforced.map(function(x) {
                                                                return x.vmid;
                                                            }).join(', ') +
                                                            '. Nessuna connessione è indicata come protetta.');
                                                    } else {
                                                        Ext.Msg.alert(gettext('Completato'),
                                                            gettext('Policy di rete applicate e verificate.'));
                                                    }
                                                }).catch(function(e) {
                                                    if (me.reload) { me.reload(); }
                                                    Ext.Msg.alert(gettext('Errore'),
                                                        (e && e.message) || gettext('applicazione fallita'));
                                                });
                                        } },
                                      { text: gettext('Chiudi'),
                                        handler: function() { w.close(); } },
                                  ],
                              });
                              w.show();
                          }).catch(function(e) {
                              Ext.Msg.alert(gettext('Errore'), e.message);
                          });
                  } },
                '->',
                { text: gettext('Aggiorna'), iconCls: 'fa fa-refresh',
                  handler: me.reload },
            ],
        });
        me.items = [me.grid];
        me.reload = me.reload.bind(me);
        PVE.redis.API.bus.on('refresh', me.reload, me);
        me.on('destroy', function() {
            PVE.redis.API.bus.un('refresh', me.reload, me);
        });
        me.callParent();
        me.reload();
    },

    reload: function() {
        var me = this;
        me.loadFirewallState();
        PVE.redis.API.q('/workloads').then(function(list) {
            me.store.loadData(list);
        }).catch(function(e) {
            Ext.Msg.alert(gettext('Errore'), e.message);
        });
    },

    loadFirewallState: function() {
        var me = this;
        if (!me.fwBanner || me.fwBanner.destroyed) { return; }
        // Evita refresh concorrenti: l'ultima risposta vince, mai una vecchia
        me.fwSeq = (me.fwSeq || 0) + 1;
        var seq = me.fwSeq;
        PVE.redis.API.q('/firewall/status').then(function(res) {
            if (seq !== me.fwSeq || me.fwBanner.destroyed) { return; }
            var fw = PVE.redis.Utils.normalizeFirewall(res);
            var m = PVE.redis.Utils.firewallMeta(fw.firewall_status);
            var txt = '<b>' + m.text + '</b>';
            if (fw.reason) {
                txt += ' — ' + Ext.htmlEncode(fw.reason);
            }
            if (fw.secure !== true) {
                txt += ' <span class="prm-err">(' +
                    gettext('fail-closed: nessuna connessione indicata come ' +
                             'protetta') + ')</span>';
            }
            txt += ' <span class="prm-off">[' + (fw.checked_at || '') +
                   ']</span>';
            var color = fw.firewall_status === 'enforced' ? '#6fcf6f'
                : (fw.firewall_status === 'blocked' ? '#ce3c3c' : '#e0a800');
            me.fwBanner.update('<span style="color:' + color + ';">' +
                               txt + '</span>');
        }).catch(function(e) {
            if (seq !== me.fwSeq || me.fwBanner.destroyed) { return; }
            // Errore di rete: non conservare lo stato precedente (obsoleto)
            me.fwBanner.update('<span class="prm-err">' +
                gettext('Stato firewall non determinabile (NON protetta)') +
                ': ' + Ext.htmlEncode(e.message || '') + '</span>');
        });
    },
});

// ---------------------------------------------------------------------------
// Card: Modifiche (change management)
// ---------------------------------------------------------------------------
Ext.define('PVE.redis.CardChanges', {
    extend: 'Ext.panel.Panel',
    alias: 'widget.prmChangesCard',

    layout: 'fit',
    border: false,

    initComponent: function() {
        var me = this;
        me.store = Ext.create('Ext.data.Store', {
            fields: ['id', 'instance', 'actor', 'comment', 'status', 'created',
                     'applied_at', 'impact', 'validation'],
            sorters: [{ property: 'created', direction: 'DESC' }],
        });
        me.grid = Ext.create('Ext.grid.Panel', {
            border: false,
            store: me.store,
            columns: [
                { text: gettext('ID'), dataIndex: 'id', width: 160 },
                { text: gettext('Istanza'), dataIndex: 'instance', width: 140 },
                { text: gettext('Attore'), dataIndex: 'actor', width: 120,
                  renderer: function(v) { return v || '-'; } },
                { text: gettext('Commento'), dataIndex: 'comment', width: 240,
                  renderer: function(v) { return v || '-'; } },
                { text: gettext('Stato'), dataIndex: 'status', width: 110,
                  renderer: PVE.redis.Utils.changeStatusRenderer },
                { text: gettext('Creato'), dataIndex: 'created', width: 150 },
                { text: gettext('Validazione'), dataIndex: 'validation',
                  width: 100,
                  renderer: function(v) {
                      return v && v.ok
                          ? '<span class="prm-ok">OK</span>'
                          : '<span class="prm-err">' +
                            gettext('errori') + '</span>';
                  } },
                { text: gettext('Impatto'), dataIndex: 'impact', flex: 1,
                  renderer: function(v) {
                      var n = Object.keys(v || {}).length;
                      return n ? gettext('direttive coinvolte') + ': ' + n : '-';
                  } },
            ],
            tbar: [
                { text: gettext('Dettaglio / Applica'),
                  iconCls: 'fa fa-play-circle',
                  handler: function() {
                      var r = me.grid.getSelection()[0];
                      if (r) { PVE.redis.UI.changeDetail(r.get('id'),
                                                         me.reload); }
                  } },
                { text: gettext('Rollback'), iconCls: 'fa fa-undo',
                  handler: function() {
                      var r = me.grid.getSelection()[0];
                      if (!r) { return; }
                      PVE.redis.API.post('/changes/' + r.get('id') +
                                         '/rollback').then(function() {
                          me.reload();
                      }).catch(function(e) {
                          Ext.Msg.alert(gettext('Errore'), e.message);
                      });
                  } },
                { text: gettext('Elimina (staging)'),
                  iconCls: 'fa fa-trash-o',
                  handler: function() {
                      var r = me.grid.getSelection()[0];
                      if (!r) { return; }
                      PVE.redis.API.del('/changes/' + r.get('id'))
                          .then(function() { me.reload(); })
                          .catch(function(e) {
                              Ext.Msg.alert(gettext('Errore'), e.message);
                          });
                  } },
                { text: gettext('Cronologia versioni'),
                  iconCls: 'fa fa-history',
                  handler: function() {
                      PVE.redis.UI.historyWindow('', me.reload);
                  } },
                '->',
                { text: gettext('Aggiorna'), iconCls: 'fa fa-refresh',
                  handler: me.reload },
            ],
        });
        me.items = [me.grid];
        me.reload = me.reload.bind(me);
        PVE.redis.API.bus.on('refresh', me.reload, me);
        me.on('destroy', function() {
            PVE.redis.API.bus.un('refresh', me.reload, me);
        });
        me.callParent();
        me.reload();
    },

    reload: function() {
        var me = this;
        PVE.redis.API.q('/changes').then(function(list) {
            me.store.loadData(list);
        }).catch(function(e) {
            Ext.Msg.alert(gettext('Errore'), e.message);
        });
    },
});

// ---------------------------------------------------------------------------
// Card: Impostazioni (settings, utenti, eventi, sistema)
// ---------------------------------------------------------------------------
Ext.define('PVE.redis.CardSettings', {
    extend: 'Ext.tab.Panel',
    alias: 'widget.prmSettingsCard',

    border: false,

    initComponent: function() {
        var me = this;

        me.settingsForm = Ext.create('Ext.form.Panel', {
            title: gettext('Impostazioni'),
            iconCls: 'fa fa-gear',
            bodyPadding: 10,
            scrollable: true,
            layout: 'anchor',
            items: [],
            tbar: [
                { text: gettext('Salva'), iconCls: 'fa fa-save',
                  handler: me.saveSettings },
                { text: gettext('Ricarica'), iconCls: 'fa fa-refresh',
                  handler: me.loadSettings },
            ],
        });

        me.usersGrid = Ext.create('Ext.grid.Panel', {
            title: gettext('Utenti locali'),
            iconCls: 'fa fa-users',
            store: Ext.create('Ext.data.Store', {
                fields: ['username', 'role', 'created'],
            }),
            columns: [
                { text: gettext('Utente'), dataIndex: 'username', width: 180 },
                { text: gettext('Ruolo'), dataIndex: 'role', width: 120 },
                { text: gettext('Creato'), dataIndex: 'created', width: 180 },
            ],
            tbar: [
                { text: gettext('Aggiungi'), iconCls: 'fa fa-user-plus',
                  handler: function() {
                      PVE.redis.UI.localUserEditor(null, me.loadUsers);
                  } },
                { text: gettext('Password'), iconCls: 'fa fa-key',
                  handler: function() {
                      var r = me.usersGrid.getSelection()[0];
                      if (r) { PVE.redis.UI.localUserEditor(r.data,
                                                            me.loadUsers); }
                  } },
                { text: gettext('Elimina'), iconCls: 'fa fa-trash-o',
                  handler: function() {
                      var r = me.usersGrid.getSelection()[0];
                      if (!r) { return; }
                      PVE.redis.API.del('/auth/users/' +
                          encodeURIComponent(r.get('username')))
                          .then(function() { me.loadUsers(); })
                          .catch(function(e) {
                              Ext.Msg.alert(gettext('Errore'), e.message);
                          });
                  } },
            ],
        });

        me.eventsGrid = Ext.create('Ext.grid.Panel', {
            title: gettext('Eventi'),
            iconCls: 'fa fa-bell-o',
            store: Ext.create('Ext.data.Store', {
                fields: ['ts', 'level', 'message'],
            }),
            columns: [
                { text: gettext('Data'), dataIndex: 'ts', width: 160 },
                { text: gettext('Livello'), dataIndex: 'level', width: 90,
                  renderer: function(v) {
                      var cls = { info: 'prm-info', warning: 'prm-warn',
                                  error: 'prm-err' }[v] || 'prm-off';
                      return '<span class="' + cls + '">' +
                          Ext.htmlEncode(v || '-') + '</span>';
                  } },
                { text: gettext('Messaggio'), dataIndex: 'message', flex: 1 },
            ],
            tbar: [
                { text: gettext('Aggiorna'), iconCls: 'fa fa-refresh',
                  handler: me.loadEvents },
            ],
        });

        me.sysArea = Ext.create('Ext.form.field.TextArea', {
            readOnly: true, height: 420,
            fieldStyle: 'font-family: monospace; font-size: 11px;',
        });
        me.sysPanel = Ext.create('Ext.panel.Panel', {
            title: gettext('Sistema'),
            iconCls: 'fa fa-info-circle',
            bodyPadding: 10,
            items: [me.sysArea],
            tbar: [
                { text: gettext('Aggiorna'), iconCls: 'fa fa-refresh',
                  handler: function() {
                      PVE.redis.API.q('/system/info').then(function(d) {
                          me.sysArea.setValue(
                              JSON.stringify(d, null, 2));
                      }).catch(function(e) {
                          Ext.Msg.alert(gettext('Errore'), e.message);
                      });
                  } },
            ],
        });

        me.items = [me.settingsForm, me.usersGrid, me.eventsGrid, me.sysPanel];
        me.loadSettings = me.loadSettings.bind(me);
        me.saveSettings = me.saveSettings.bind(me);
        me.loadUsers = me.loadUsers.bind(me);
        me.loadEvents = me.loadEvents.bind(me);
        me.callParent();
        me.loadSettings();
        me.loadUsers();
        me.loadEvents();
        PVE.redis.API.q('/system/info').then(function(d) {
            me.sysArea.setValue(JSON.stringify(d, null, 2));
        }).catch(function() {});
        PVE.redis.API.bus.on('refresh', function() {
            me.loadSettings();
            me.loadUsers();
            me.loadEvents();
        }, me);
        me._onRefresh = function() {
            me.loadSettings();
            me.loadUsers();
            me.loadEvents();
        };
        me.on('destroy', function() {
            PVE.redis.API.bus.un('refresh', me._onRefresh, me);
        });
    },

    loadSettings: function() {
        var me = this;
        PVE.redis.API.q('/settings').then(function(s) {
            me.settingsForm.removeAll();
            Object.keys(s || {}).sort().forEach(function(k) {
                var v = s[k];
                var isList = Array.isArray(v);
                var disp = v === null || v === undefined ? '' :
                    (isList ? JSON.stringify(v) : String(v));
                me.settingsForm.add({
                    xtype: isList ? 'textarea' : 'textfield',
                    fieldLabel: k,
                    name: 'k_' + k,
                    value: disp,
                    labelWidth: 220,
                    anchor: '100%',
                    height: isList ? 60 : undefined,
                });
            });
        }).catch(function(e) {
            Ext.Msg.alert(gettext('Errore'), e.message);
        });
    },

    saveSettings: function() {
        var me = this;
        var values = me.settingsForm.getForm().getValues();
        var body = {};
        Object.keys(values).forEach(function(k) {
            var key = k.substring(2);
            body[key] = PVE.redis.Utils.parseJSONField(values[k],
                                                       values[k]);
        });
        PVE.redis.API.put('/settings', body).then(function() {
            Ext.Msg.show({ title: gettext('Salvataggio'),
                           message: gettext('impostazioni salvate'),
                           buttons: Ext.Msg.OK });
        }).catch(function(e) {
            Ext.Msg.alert(gettext('Errore'), e.message);
        });
    },

    loadUsers: function() {
        var me = this;
        PVE.redis.API.q('/auth/users').then(function(list) {
            if (me.destroyed || !me.usersGrid || me.usersGrid.destroyed) {
                return;
            }
            me.usersGrid.getStore().loadData(list);
        }).catch(function(e) {
            Ext.Msg.alert(gettext('Errore'), e.message);
        });
    },

    loadEvents: function() {
        var me = this;
        PVE.redis.API.q('/events?limit=100').then(function(list) {
            if (me.destroyed || !me.eventsGrid || me.eventsGrid.destroyed) {
                return;
            }
            me.eventsGrid.getStore().loadData(list);
        }).catch(function(e) {
            Ext.Msg.alert(gettext('Errore'), e.message);
        });
    },
});

/* Panoramica del cluster locale Redis (voce "Redis" del menu del nodo):
 * stesso tipo di visualizzazione del Sommario Datacenter (PVE.dc.Summary),
 * ma riferita SOLO alle istanze Redis locali: pannello Stato con widget
 * salute nativi (pveHealthWidget) e conteggio istanze attive/ferme,
 * pannello Risorse con 3 gauge nativi (proxmoxGauge) CPU/Memoria/Disco
 * aggregati e griglia istanze (come la griglia Nodes). */
Ext.define('PVE.redis.ClusterCard', {
    extend: 'Ext.panel.Panel',
    alias: 'widget.prmClusterCard',

    scrollable: true,
    bodyPadding: 5,
    layout: 'column',
    minWidth: 700,
    defaults: { padding: 5, columnWidth: 1 },

    initComponent: function() {
        var me = this;
        me.items = [
            {
                // come PVE.dc.Health: widget stato + conteggi + aggiornamenti
                title: gettext('Stato'),
                height: 220,
                layout: { type: 'hbox', align: 'stretch' },
                defaults: { flex: 1, xtype: 'box',
                            style: { 'text-align': 'center' } },
                items: [
                    { itemId: 'clusterstatus', xtype: 'pveHealthWidget',
                      title: gettext('Stato') },
                    {
                        itemId: 'nodestatus',
                        data: { online: 0, offline: 0 },
                        tpl: [
                            '<h3>' + gettext('Istanze') + '</h3><br />',
                            '<div style="width: 150px;margin: auto;' +
                                'font-size: 12pt">',
                            '<div class="left-aligned">',
                            '<i class="good fa fa-fw fa-check">&nbsp;</i>',
                            gettext('Attive'),
                            '</div>',
                            '<div class="right-aligned">{online}</div>',
                            '<br /><br />',
                            '<div class="left-aligned">',
                            '<i class="critical fa fa-fw fa-times">&nbsp;</i>',
                            gettext('Ferme'),
                            '</div>',
                            '<div class="right-aligned">{offline}</div>',
                            '</div>',
                        ],
                    },
                    { itemId: 'updates', xtype: 'pveHealthWidget',
                      title: gettext('Aggiornamenti') },
                ],
            },
            {
                // come le Risorse del Sommario Datacenter: 3 gauge
                title: gettext('Risorse'),
                minHeight: 250,
                layout: { type: 'hbox', align: 'stretch' },
                defaults: { xtype: 'proxmoxGauge', flex: 1 },
                items: [
                    { title: gettext('CPU'), itemId: 'cpu' },
                    { title: gettext('Memoria'), itemId: 'memory',
                      warningThreshold: 0.9, criticalThreshold: 0.975 },
                    { title: gettext('Disco'), itemId: 'disk',
                      warningThreshold: 0.9, criticalThreshold: 0.975 },
                ],
            },
            {
                // come la griglia Nodes del Sommario Datacenter
                itemId: 'grid', xtype: 'prmInstancesGrid',
                height: 250, minHeight: 250,
            },
        ];
        me.callParent();

        // riferimenti ai widget annidati nei pannelli Stato/Risorse
        me.clusterW = me.down('#clusterstatus');
        me.nodeW = me.down('#nodestatus');
        me.updateW = me.down('#updates');
        me.gaugeCpu = me.down('#cpu');
        me.gaugeMem = me.down('#memory');
        me.gaugeDisk = me.down('#disk');

        // fattore di colonne come il Sommario Datacenter (updateColumns)
        var sp = Ext.state.Manager.getProvider();
        me.mon(sp, 'statechange', function(provider, key) {
            if (key !== 'summarycolumns') { return; }
            Proxmox.Utils.updateColumns(me);
        });
        me.on('resize', function() { Proxmox.Utils.updateColumns(me); });

        me.load = function() {
            if (me.destroyed) { return; }
            return Promise.all([
                PVE.redis.API.q('/instances'),
                PVE.redis.API.q('/updates/redis')
                    .catch(function() { return null; }),
            ]).then(function(res) {
                if (me.destroyed) { return; }
                var list = res[0] || [];
                var upd = res[1];
                var active = list.filter(function(i) {
                    return i.status === 'active';
                });
                var stopped = list.length - active.length;

                var nw = me.nodeW;
                nw.update(Ext.apply(nw.data,
                    { online: active.length, offline: stopped }));
                me.clusterW.updateHealth({
                    iconCls: PVE.Utils.get_health_icon(
                        stopped === 0 ? 'good' : 'warning', true),
                    text: list.length === 0
                        ? gettext('Nessuna istanza configurata')
                        : (stopped === 0
                            ? gettext('Tutte le istanze attive')
                            : Ext.String.format(
                                gettext('{0} istanze ferme'), stopped)),
                });
                var u = me.updateW;
                if (upd && upd.update_available === true) {
                    u.updateHealth({
                        iconCls: 'warning fa-question-circle',
                        text: gettext('Aggiornamento disponibile'),
                    });
                } else if (upd && upd.update_available === false) {
                    u.updateHealth({
                        iconCls: PVE.Utils.get_health_icon('good', true),
                        text: gettext('Redis aggiornato'),
                    });
                } else {
                    u.updateHealth({
                        text: gettext('Stato aggiornamenti sconosciuto'),
                    });
                }

                // risorse aggregate (solo istanze attive)
                var sumCpu = 0, nCpu = 0, sumMem = 0, sumMax = 0,
                    sumDiskUsed = 0, sumDiskTotal = 0;
                active.forEach(function(i) {
                    var lv = i.live || {};
                    if (lv.cpu !== null && lv.cpu !== undefined &&
                        !isNaN(lv.cpu)) {
                        sumCpu += Number(lv.cpu); nCpu++;
                    }
                    sumMem += Number(lv.used_memory || 0);
                    sumMax += Number(lv.maxmemory || 0);
                    if (lv.disk) {
                        sumDiskUsed += Number(lv.disk.used || 0);
                        sumDiskTotal += Number(lv.disk.total || 0);
                    }
                });
                var cpuV = nCpu ? sumCpu / nCpu : 0;
                me.gaugeCpu.updateValue(
                    Math.min(1, cpuV / 100), cpuV.toFixed(2) + '%');
                var memV = sumMax > 0 ? sumMem / sumMax : 0;
                me.gaugeMem.updateValue(
                    Math.min(1, memV),
                    sumMax > 0
                        ? (memV * 100).toFixed(2) + '% (' +
                          PVE.redis.Utils.fmtBytes(sumMem) + ' ' +
                          gettext('di') + ' ' +
                          PVE.redis.Utils.fmtBytes(sumMax) + ')'
                        : gettext('N/D'));
                var diskV = sumDiskTotal > 0
                    ? sumDiskUsed / sumDiskTotal : 0;
                me.gaugeDisk.updateValue(
                    Math.min(1, diskV),
                    sumDiskTotal > 0
                        ? (diskV * 100).toFixed(2) + '% (' +
                          PVE.redis.Utils.fmtBytes(sumDiskUsed) + ' ' +
                          gettext('di') + ' ' +
                          PVE.redis.Utils.fmtBytes(sumDiskTotal) + ')'
                        : gettext('N/D'));
            }).catch(function() {});
        };
        me.load = me.load.bind(me);
        PVE.redis.API.bus.on('refresh', me.load, me);
        PVE.redis.API.bus.on('instanceschanged', me.load, me);
        me.on('destroy', function() {
            try {
                PVE.redis.API.bus.un('refresh', me.load, me);
                PVE.redis.API.bus.un('instanceschanged', me.load, me);
                if (me._task) { Ext.TaskManager.stop(me._task); }
            } catch (e) { /* mai interrompere la distruzione */ }
        });
        me.load();
        // cadenza come lo stato del Sommario Datacenter (3 s)
        me._task = Ext.TaskManager.start({
            run: function() {
                // Anti-sovrapposizione: vedi me._taskSummary.
                if (me.destroyed || me._loadBusy) { return; }
                me._loadBusy = true;
                try { me.load(); } finally { me._loadBusy = false; }
            },
            interval: 3000,
        });
    },
});

// ---------------------------------------------------------------------------
// Card: Backup e Restore (RDB/AOF/config/ACL) — nativa, stile PVE
// ---------------------------------------------------------------------------
Ext.define('PVE.redis.CardBackup', {
    extend: 'Ext.panel.Panel',
    alias: 'widget.prmBackupCard',

    layout: 'border',
    border: false,

    initComponent: function() {
        var me = this;

        me.instGrid = Ext.create('Ext.grid.Panel', {
            region: 'west', width: 330, split: true,
            title: gettext('Istanza'),
            iconCls: 'fa fa-server',
            store: Ext.create('Ext.data.Store', {
                fields: ['name', 'port', 'status'],
                sorters: [{ property: 'name', direction: 'ASC' }],
            }),
            columns: [
                { text: gettext('Stato'), dataIndex: 'status', width: 90,
                  renderer: PVE.redis.Utils.statusRenderer },
                { text: gettext('Nome'), dataIndex: 'name', flex: 1 },
                { text: gettext('Porta'), dataIndex: 'port', width: 60 },
            ],
            selModel: 'rowmodel',
        });

        me.bkGrid = Ext.create('Ext.grid.Panel', {
            region: 'center',
            title: gettext('Backup'),
            iconCls: 'fa fa-archive',
            store: Ext.create('Ext.data.Store', {
                fields: ['id', 'created', 'mode', 'redis_version', 'size',
                         'verified', 'files', 'comment'],
                sorters: [{ property: 'created', direction: 'DESC' }],
            }),
            columns: [
                { text: gettext('Verificato'), dataIndex: 'verified', width: 90,
                  renderer: function(v) {
                      return v
                          ? '<span class="prm-ok">\u25CF</span> ' +
                            gettext('sì')
                          : '<span class="prm-err">\u25CF</span> ' +
                            gettext('no');
                  } },
                { text: gettext('Creato'), dataIndex: 'created', width: 150 },
                { text: gettext('Modalità'), dataIndex: 'mode', width: 90 },
                { text: gettext('Redis'), dataIndex: 'redis_version',
                  width: 80 },
                { text: gettext('Dimensione'), dataIndex: 'size', width: 100,
                  renderer: PVE.redis.Utils.fmtBytes },
                { text: gettext('File'), dataIndex: 'files', width: 160,
                  renderer: PVE.redis.Utils.arr },
                { text: gettext('Note'), dataIndex: 'comment', flex: 1,
                  renderer: function(v) { return v || '-'; } },
            ],
            tbar: [
                {
                    text: gettext('Crea backup'), iconCls: 'fa fa-plus-circle',
                    handler: function() {
                        var i = me.selectedInst();
                        if (!i) { return; }
                        me.createWindow(i.get('name'));
                    },
                },
                {
                    text: gettext('Verifica'), iconCls: 'fa fa-check-square-o',
                    handler: function() {
                        var i = me.selectedInst();
                        var b = me.selectedBk();
                        if (!i || !b) { return; }
                        PVE.redis.API.q('/instances/' +
                            encodeURIComponent(i.get('name')) +
                            '/backups/' + encodeURIComponent(b.get('id')))
                            .then(function(d) {
                                me.infoWindow(gettext('Verifica integrità'),
                                    JSON.stringify(d, null, 2));
                            }).catch(me.apiError);
                    },
                },
                {
                    text: gettext('Anteprima ripristino'),
                    iconCls: 'fa fa-eye',
                    handler: function() {
                        var i = me.selectedInst();
                        var b = me.selectedBk();
                        if (!i || !b) { return; }
                        PVE.redis.API.q('/instances/' +
                            encodeURIComponent(i.get('name')) +
                            '/backups/' + encodeURIComponent(b.get('id')) +
                            '/preview')
                            .then(function(d) {
                                me.infoWindow(gettext('Anteprima ripristino'),
                                    JSON.stringify(d, null, 2));
                            }).catch(me.apiError);
                    },
                },
                {
                    text: gettext('Ripristina'), iconCls: 'fa fa-undo',
                    handler: function() {
                        var i = me.selectedInst();
                        var b = me.selectedBk();
                        if (!i || !b) { return; }
                        me.restoreConfirm(i.get('name'), b.get('id'));
                    },
                },
                '-',
                {
                    text: gettext('Elimina'), iconCls: 'fa fa-trash-o',
                    handler: function() {
                        var i = me.selectedInst();
                        var b = me.selectedBk();
                        if (!i || !b) { return; }
                        PVE.redis.Utils.confirm(gettext('Conferma'),
                            gettext('Eliminare il backup') + ' "' +
                            b.get('id') + '"?',
                            function(btn) {
                                if (btn !== 'yes') { return; }
                                PVE.redis.API.request('DELETE',
                                    '/instances/' +
                                    encodeURIComponent(i.get('name')) +
                                    '/backups/' +
                                    encodeURIComponent(b.get('id')))
                                    .then(function() { me.reloadBackups(); })
                                    .catch(me.apiError);
                            });
                    },
                },
                '-',
                {
                    text: gettext('Policy backup'), iconCls: 'fa fa-clock-o',
                    handler: function() {
                        var i = me.selectedInst();
                        if (!i) { return; }
                        me.policyWindow(i.get('name'));
                    },
                },
                {
                    text: gettext('Esegui ora'), iconCls: 'fa fa-play',
                    handler: function() {
                        var i = me.selectedInst();
                        if (!i) { return; }
                        PVE.redis.API.post('/instances/' +
                            encodeURIComponent(i.get('name')) +
                            '/backup-policy/run')
                            .then(function() { me.reloadBackups(); })
                            .catch(me.apiError);
                    },
                },
                '->',
                {
                    text: gettext('Aggiorna'), iconCls: 'fa fa-refresh',
                    handler: function() { me.reloadBackups(); },
                },
            ],
            selModel: 'rowmodel',
        });

        me.items = [me.instGrid, me.bkGrid];
        me.callParent();
        me.apiError = function(e) {
            Ext.Msg.alert(gettext('Errore'), e.message ||
                          gettext('operazione fallita'));
        };
        me.reloadInstances = me.reloadInstances.bind(me);
        me.reloadBackups = me.reloadBackups.bind(me);
        me.instGrid.on('selectionchange', function() {
            me.reloadBackups();
        });
        PVE.redis.API.bus.on('instanceschanged', me.reloadInstances, me);
        me.on('destroy', function() {
            PVE.redis.API.bus.un('instanceschanged', me.reloadInstances, me);
        });
        me.reloadInstances();
    },

    selectedInst: function() {
        return this.instGrid.getSelection()[0] || null;
    },

    selectedBk: function() {
        return this.bkGrid.getSelection()[0] || null;
    },

    reloadInstances: function() {
        var me = this;
        return PVE.redis.API.q('/instances').then(function(list) {
            me.instGrid.getStore().loadData(list || []);
            if (me.instGrid.getSelection().length === 0 &&
                me.instGrid.getStore().getCount() > 0) {
                me.instGrid.setSelection(
                    me.instGrid.getStore().getAt(0));
            }
            me.reloadBackups();
        }).catch(function() {});
    },

    reloadBackups: function() {
        var me = this;
        var i = me.selectedInst();
        if (!i) {
            me.bkGrid.getStore().loadData([]);
            return Promise.resolve();
        }
        return PVE.redis.API.q('/instances/' +
            encodeURIComponent(i.get('name')) + '/backups')
            .then(function(list) {
                me.bkGrid.getStore().loadData(list || []);
            }).catch(me.apiError);
    },

    createWindow: function(name) {
        var me = this;
        var win = Ext.create('Ext.window.Window', {
            title: gettext('Crea backup') + ' - ' + name,
            width: 420, modal: true,
            layout: 'fit',
            items: [{
                xtype: 'form', bodyPadding: 10,
                layout: 'anchor', defaults: { anchor: '100%' },
                items: [
                    { xtype: 'combobox', fieldLabel: gettext('Modalità'),
                      name: 'mode', value: 'full',
                      editable: false,
                      store: ['full', 'rdb', 'aof'],
                      queryMode: 'local',
                    },
                    { xtype: 'textfield', fieldLabel: gettext('Note'),
                      name: 'comment', allowBlank: true },
                ],
                buttons: [
                    { text: gettext('Annulla'), handler: function() {
                        win.close();
                    } },
                    { text: gettext('Crea'), handler: function() {
                        var form = win.down('form').getForm();
                        if (!form.isValid()) { return; }
                        PVE.redis.API.post('/instances/' +
                            encodeURIComponent(name) + '/backups',
                            form.getValues())
                            .then(function() { win.close(); me.reloadBackups(); })
                            .catch(me.apiError);
                    } },
                ],
            }],
        });
        win.show();
    },

    policyWindow: function(name) {
        var me = this;
        var win = Ext.create('Ext.window.Window', {
            title: gettext('Policy backup automatici') + ' - ' + name,
            width: 480, modal: true, layout: 'fit',
            items: [{
                xtype: 'form', bodyPadding: 10,
                defaults: { labelWidth: 160, anchor: '100%' },
                items: [
                    { xtype: 'checkbox', name: 'enabled', fieldLabel:
                      gettext('Backup automatici (timer systemd)') },
                    { xtype: 'combobox', name: 'frequency',
                      fieldLabel: gettext('Frequenza'), value: 'daily',
                      editable: false, forceSelection: true,
                      store: ['hourly', 'daily', 'weekly'],
                      queryMode: 'local' },
                    { xtype: 'combobox', name: 'mode',
                      fieldLabel: gettext('Modalità'), value: 'full',
                      editable: false, forceSelection: true,
                      store: ['full', 'rdb', 'aof'],
                      queryMode: 'local' },
                    { xtype: 'numberfield', name: 'keep',
                      fieldLabel: gettext('Retention (n. backup)'),
                      minValue: 1, maxValue: 5000, value: 7,
                      emptyText: gettext('globale (backup_keep)'),
                      allowBlank: true },
                    { xtype: 'displayfield', name: 'next_run',
                      fieldLabel: gettext('Prossima esecuzione'),
                      value: '-' },
                ],
                buttons: [
                    { text: gettext('Annulla'), handler: function() {
                        win.close();
                    } },
                    { text: gettext('Salva'), handler: function() {
                        var form = win.down('form').getForm();
                        if (!form.isValid()) { return; }
                        var v = form.getValues();
                        var body = { enabled: !!v.enabled,
                                     frequency: v.frequency,
                                     mode: v.mode,
                                     keep: v.keep ? parseInt(v.keep, 10)
                                          : null };
                        PVE.redis.API.put('/instances/' +
                            encodeURIComponent(name) + '/backup-policy', body)
                            .then(function(d) {
                                win.close();
                                if (d && d.next_run) {
                                    Ext.Msg.alert(gettext('Policy salvata'),
                                        gettext('Prossima esecuzione') + ': ' +
                                        d.next_run);
                                }
                            }).catch(me.apiError);
                    } },
                ],
            }],
        });
        PVE.redis.API.q('/instances/' + encodeURIComponent(name) +
                        '/backup-policy').then(function(p) {
            if (win.destroyed) { return; }
            var form = win.down('form').getForm();
            if (p.enabled !== undefined) {
                form.setValues({
                    enabled: !!p.enabled,
                    frequency: p.frequency || 'daily',
                    mode: p.mode || 'full',
                    keep: p.keep || null,
                    next_run: p.next_run || '-',
                });
            }
        }).catch(me.apiError);
        win.show();
    },

    restoreConfirm: function(name, bid) {
        var me = this;
        Ext.Msg.show({
            title: gettext('Ripristino'),
            message: gettext('Ripristinare il backup') + ' "' + bid + '" ' +
                     gettext('sull\'istanza') + ' "' + name + '"?\n' +
                     gettext('I dati correnti verranno conservati per il rollback.'),
            buttons: Ext.Msg.OKCANCEL,
            icon: Ext.Msg.QUESTION,
            fn: function(btn) {
                if (btn !== 'ok') { return; }
                PVE.redis.API.post('/instances/' +
                    encodeURIComponent(name) + '/backups/' +
                    encodeURIComponent(bid) + '/restore',
                    { confirm: true })
                    .then(function(d) {
                        Ext.Msg.alert(gettext('Ripristino completato'),
                            JSON.stringify(d, null, 2));
                        me.reloadBackups();
                        PVE.redis.API.bus.fireEvent('instanceschanged');
                    }).catch(me.apiError);
            },
        });
    },

    infoWindow: function(title, text) {
        var win = Ext.create('Ext.window.Window', {
            title: title, width: 560, height: 380, modal: true,
            layout: 'fit',
            items: [{ xtype: 'textarea', readOnly: true, value: text,
                      scrollable: true }],
        });
        win.show();
    },
});

/* Registra il gruppo "Redis" nel menu del NODO (pve), SOTTO Ceph e
 * SOPRA Replication.
 *
 * Il menu laterale viene costruito da PVE.panel.Config.initComponent tramite
 * insertNodes(me.items) PRIMA della fine della catena di initComponent (poi
 * me.items viene eliminato): un push effettuato dopo callParent sarebbe
 * invisibile, per questo si aggancia insertNodes.
 *
 * La prima voce è l'intestazione del gruppo (come "Permessi"/pveACLView) e
 * le successive hanno groups: ['redis'] → stesso identico meccanismo del
 * sottomenu Permessi (Utenti, API Token, Doppio fattore, ...). */
Ext.override(PVE.node.Config, {
    insertNodes: function(items) {
        var me = this;
        try {
            if (items && !items.some(function(i) {
                return i.itemId === 'redis';
            })) {
                var header = {
                    title: gettext('Redis'),
                    itemId: 'redis',
                    iconCls: 'pve-redis-menu-icon',
                    // panoramica del cluster locale, tipo Sommario Datacenter
                    xtype: 'prmClusterCard',
                    expandedOnInit: true,
                };
                var children = [
                    ['redis-dashboard', gettext('Dashboard'),
                     'prmDashboardCard', 'fa fa-dashboard'],
                    ['redis-instances', gettext('Istanze'),
                     'prmInstancesCard', 'fa fa-server'],
                    ['redis-config', gettext('Configurazione'),
                     'prmConfigCard', 'fa fa-sliders'],
                    ['redis-acl', gettext('ACL'), 'prmAclCard',
                     'fa fa-user-secret'],
                    ['redis-profiles', gettext('Profili'),
                     'prmProfilesCard', 'fa fa-clone'],
                    ['redis-backup', gettext('Backup'),
                     'prmBackupCard', 'fa fa-archive'],
                    ['redis-workloads', gettext('Workload PVE'),
                     'prmWorkloadsCard', 'fa fa-cubes'],
                    ['redis-changes', gettext('Modifiche'),
                     'prmChangesCard', 'fa fa-exchange'],
                    ['redis-settings', gettext('Impostazioni'),
                     'prmSettingsCard', 'fa fa-gear'],
                ].map(function(c) {
                    return {
                        itemId: c[0],
                        title: c[1],
                        xtype: c[2],
                        iconCls: c[3],
                        groups: ['redis'],
                    };
                });
                var all = [header].concat(children);
                var pos = -1;
                // SOTTO Ceph (dopo ceph-pools) e SOPRA Replication
                items.forEach(function(i, idx) {
                    if (i.itemId === 'replication') { pos = idx; }
                });
                if (pos < 0) {
                    items.forEach(function(i, idx) {
                        if (i.itemId === 'ceph' ||
                            (i.groups &&
                             i.groups.indexOf('ceph') >= 0)) {
                            pos = idx + 1;
                        }
                    });
                }
                if (pos >= 0) {
                    Array.prototype.splice.apply(items,
                        [pos, 0].concat(all));
                } else {
                    Array.prototype.push.apply(items, all);
                }
            }
        } catch (e) {
            console.error('pve-redis: errore registrazione scheda', e);
        }
        return me.callParent(arguments);
    },
});
