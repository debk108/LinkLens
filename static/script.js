
(function () {
    "use strict";

    const MAX_LENGTH = 5000;

    const el = {
        input: document.getElementById("userInput"),
        counter: document.getElementById("charCounter"),
        analyseBtn: document.getElementById("analyseBtn"),
        clearBtn: document.getElementById("clearBtn"),
        errorBox: document.getElementById("errorBox"),
        loadingBox: document.getElementById("loadingBox"),
        results: document.getElementById("results"),
        gauge: document.getElementById("gauge"),
        scoreValue: document.getElementById("scoreValue"),
        riskBadge: document.getElementById("riskBadge"),
        riskTitle: document.getElementById("riskTitle"),
        barFill: document.getElementById("barFill"),
        recommendation: document.getElementById("recommendation"),
        targetCard: document.getElementById("targetCard"),
        targetList: document.getElementById("targetList"),
        findingsList: document.getElementById("findingsList"),
        phrasesCard: document.getElementById("phrasesCard"),
        phrasesGroups: document.getElementById("phrasesGroups"),
        urlResultsCard: document.getElementById("urlResultsCard"),
        urlResults: document.getElementById("urlResults"),
        navToggle: document.getElementById("navToggle"),
        navLinks: document.getElementById("navLinks")
    };

    const RECOMMENDATIONS = {
        LOW: "No strong warning signs were found. Stay cautious: only enter personal details on sites you reached yourself, not through a link someone sent you.",

        MEDIUM: "Some warning signs were found. Don't click the link or reply yet. Contact the organisation using a website or phone number you already trust to confirm the message is real.",

        HIGH: "Several warning signs were found. Do not click the link, open attachments or share any details. Delete the message, and report it if it claims to be from a bank or service you use."
    };

    const RISK_TITLES = {
        LOW: "Low risk",
        MEDIUM: "Medium risk",
        HIGH: "High risk"
    };

    let isLoading = false;


    /* ---------- Helpers ---------- */

    function make(tag, className, text) {
        const node = document.createElement(tag);

        if (className) {
            node.className = className;
        }

        if (text !== undefined && text !== null) {
            node.textContent = String(text);
        }

        return node;
    }

    function clearNode(node) {
        while (node.firstChild) {
            node.removeChild(node.firstChild);
        }
    }

    function normaliseRisk(value, score) {
        const r = typeof value === "string"
            ? value.trim().toUpperCase()
            : "";

        if (r === "LOW" || r === "MEDIUM" || r === "HIGH") {
            return r;
        }

        if (typeof score === "number") {
            return score >= 50
                ? "HIGH"
                : score >= 25
                    ? "MEDIUM"
                    : "LOW";
        }

        return "LOW";
    }

    function normaliseScore(value) {
        const n = Number(value);

        if (!Number.isFinite(n)) {
            return 0;
        }

        return Math.max(0, Math.min(100, Math.round(n)));
    }

    function findingText(item) {
        if (item === null || item === undefined) {
            return "";
        }

        if (typeof item === "string") {
            return item;
        }

        if (typeof item === "object") {
            const msg = item.message ||
                item.description ||
                item.reason ||
                item.finding ||
                item.text;

            if (msg) {
                return String(msg);
            }

            return Object.values(item)
                .filter(v => typeof v === "string")
                .join(": ");
        }

        return String(item);
    }

    function toArray(value) {
        return Array.isArray(value) ? value : [];
    }


    /* ---------- UI State ---------- */

    function showError(message) {
        el.errorBox.textContent = message;
        el.errorBox.hidden = false;
    }

    function hideError() {
        el.errorBox.hidden = true;
        el.errorBox.textContent = "";
    }

    function setLoading(state) {
        isLoading = state;

        el.analyseBtn.disabled = state;
        el.clearBtn.disabled = state;
        el.input.disabled = state;

        el.analyseBtn.classList.toggle("loading", state);

        el.analyseBtn.querySelector(".btn-label").textContent =
            state ? "Analysing..." : "Analyse";

        el.analyseBtn.setAttribute("aria-busy", String(state));

        el.loadingBox.hidden = !state;
    }

    function updateCounter() {
        const len = el.input.value.length;

        el.counter.textContent = len + " / " + MAX_LENGTH;

        el.counter.classList.toggle(
            "near-limit",
            len > MAX_LENGTH * 0.9
        );
    }

    function resetAll() {
        el.input.value = "";

        updateCounter();
        hideError();

        el.results.hidden = true;

        el.input.focus();
    }


    /* ---------- Results Rendering ---------- */

    function renderSummary(score, risk) {
        el.results.classList.remove(
            "risk-low",
            "risk-medium",
            "risk-high"
        );

        el.results.classList.add("risk-" + risk.toLowerCase());

        el.gauge.style.setProperty("--pct", score);

        el.gauge.setAttribute(
            "aria-label",
            "Risk score " + score + " out of 100"
        );

        el.scoreValue.textContent = score;
        el.riskBadge.textContent = risk;
        el.riskTitle.textContent = RISK_TITLES[risk];

        el.barFill.style.width = "0";

        requestAnimationFrame(() => {
            el.barFill.style.width = score + "%";
        });

        el.recommendation.textContent = RECOMMENDATIONS[risk];
    }

    function addKeyValue(list, label, value) {
        list.appendChild(make("dt", null, label));
        list.appendChild(make("dd", null, value));
    }

    function renderFindings(findings) {
        clearNode(el.findingsList);

        const texts = findings
            .map(findingText)
            .filter(Boolean);

        if (texts.length === 0) {
            el.findingsList.appendChild(
                make("li", "empty", "No suspicious patterns were found in this link.")
            );

            return;
        }

        texts.forEach(t => {
            el.findingsList.appendChild(make("li", null, t));
        });
    }

    function renderPhrases(phrases) {
        clearNode(el.phrasesGroups);

        const groups = phrases &&
            typeof phrases === "object" &&
            !Array.isArray(phrases)
                ? Object.entries(phrases)
                    .filter(([, list]) => toArray(list).length > 0)
                : [];

        el.phrasesCard.hidden = groups.length === 0;

        groups.forEach(([category, list]) => {
            const group = make("div", "phrase-group");

            group.appendChild(
                make("h4", null, category.replace(/_/g, " "))
            );

            const tags = make("div", "tags");

            list.forEach(p => {
                tags.appendChild(make("span", "tag", p));
            });

            group.appendChild(tags);
            el.phrasesGroups.appendChild(group);
        });
    }

    function renderUrlResults(results) {
        clearNode(el.urlResults);

        const items = toArray(results);

        el.urlResultsCard.hidden = items.length === 0;

        items.forEach(r => {
            if (!r || typeof r !== "object") {
                return;
            }

            const card = make("div", "url-item");

            // Handle invalid URLs separately
            if (r.valid === false) {
                card.appendChild(
                    make("div", "url-name", r.url || "Unrecognised link")
                );

                card.appendChild(
                    make(
                        "p",
                        "muted",
                        "Could not analyse this URL: " +
                        (r.message || "Invalid URL")
                    )
                );

                el.urlResults.appendChild(card);

                return;
            }

            const score = normaliseScore(r.score);
            const risk = normaliseRisk(r.risk, score);

            card.classList.add("risk-" + risk.toLowerCase());

            const head = make("div", "url-head");

            head.appendChild(
                make("span", "url-name", r.url || r.hostname || "Unknown link")
            );

            head.appendChild(
                make("span", "url-score", risk + " · " + score + "/100")
            );

            card.appendChild(head);

            if (r.hostname) {
                card.appendChild(
                    make("div", "muted", "Domain: " + r.hostname)
                );
            }

            const findings = toArray(r.findings)
                .map(findingText)
                .filter(Boolean);

            if (findings.length) {
                const ul = make("ul");

                findings.forEach(f => {
                    ul.appendChild(make("li", null, f));
                });

                card.appendChild(ul);
            }

            el.urlResults.appendChild(card);
        });
    }


    /* ---------- URL Analysis ---------- */

    function renderUrlAnalysis(data) {
        const score = normaliseScore(data.score);
        const risk = normaliseRisk(data.risk, score);

        renderSummary(score, risk);

        clearNode(el.targetList);

        addKeyValue(
            el.targetList,
            "Domain",
            data.hostname || "Not available"
        );

        addKeyValue(
            el.targetList,
            "Full URL",
            data.url || "Not available"
        );

        renderFindings(toArray(data.findings));

        el.phrasesCard.hidden = true;
        el.urlResultsCard.hidden = true;
    }


    /* ---------- Message Analysis ---------- */

    function renderMessageAnalysis(data) {
        const score = normaliseScore(data.message_score);
        const risk = normaliseRisk(data.message_risk, score);

        renderSummary(score, risk);

        const urls = toArray(data.urls_found)
            .filter(u => typeof u === "string");

        clearNode(el.targetList);

        if (urls.length === 0) {
            addKeyValue(
                el.targetList,
                "Links found",
                "No links detected in this message"
            );
        } else {
            urls.forEach((u, i) => {
                addKeyValue(
                    el.targetList,
                    urls.length > 1 ? "Link " + (i + 1) : "Link",
                    u
                );
            });
        }

        clearNode(el.findingsList);

        const phrases = data.suspicious_phrases || {};

        const phraseCount = Object.values(phrases)
            .reduce((n, l) => n + toArray(l).length, 0);

        const urlFindings = toArray(data.url_analysis)
            .reduce((n, r) => n + toArray(r && r.findings).length, 0);

        const summaryLines = [];

        if (phraseCount) {
            summaryLines.push(
                phraseCount + " suspicious phrase" +
                (phraseCount === 1 ? "" : "s") +
                " found in the message text."
            );
        }

        if (urlFindings) {
            summaryLines.push(
                urlFindings + " warning sign" +
                (urlFindings === 1 ? "" : "s") +
                " found in the links."
            );
        }

        if (summaryLines.length === 0) {
            el.findingsList.appendChild(
                make("li", "empty", "No suspicious phrases or link patterns were found.")
            );
        } else {
            summaryLines.forEach(t => {
                el.findingsList.appendChild(make("li", null, t));
            });
        }

        renderPhrases(data.suspicious_phrases);
        renderUrlResults(data.url_analysis);
    }


    /* ---------- Display Response ---------- */

    function renderResponse(data) {
        const isMessage =
            "message_score" in data ||
            "urls_found" in data ||
            "suspicious_phrases" in data;

        if (isMessage) {
            renderMessageAnalysis(data);
        } else {
            renderUrlAnalysis(data);
        }

        el.results.hidden = false;

        el.results.scrollIntoView({
            behavior: "smooth",
            block: "start"
        });
    }


    /* ---------- Flask API ---------- */

    async function analyse() {
        if (isLoading) {
            return;
        }

        const value = el.input.value.trim();

        hideError();

        if (!value) {
            showError("Paste a URL or message first, then select Analyse.");
            el.input.focus();

            return;
        }

        setLoading(true);
        el.results.hidden = true;

        try {
            const response = await fetch("/analyze", {
                method: "POST",

                headers: {
                    "Content-Type": "application/json"
                },

                body: JSON.stringify({
                    input: value
                })
            });

            let data = null;

            try {
                data = await response.json();
            } catch (e) {
                data = null;
            }

            if (!response.ok) {
                const detail = data && (data.error || data.message);

                throw new Error(
                    detail ||
                    "The server returned an error (" +
                    response.status +
                    "). Please try again."
                );
            }

            if (!data || typeof data !== "object") {
                throw new Error(
                    "The server sent a response LinkLens couldn't read."
                );
            }

            if (data.valid === false) {
                throw new Error(
                    data.error ||
                    data.message ||
                    "That input couldn't be analysed. Check it and try again."
                );
            }

            renderResponse(data);

        } catch (err) {
            const offline = err instanceof TypeError;

            showError(
                offline
                    ? "Couldn't reach the LinkLens server. Check your connection and that the app is running."
                    : err.message
            );

        } finally {
            setLoading(false);
        }
    }


    /* ---------- Event Listeners ---------- */

    el.input.addEventListener("input", updateCounter);

    el.input.addEventListener("keydown", e => {
        if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
            analyse();
        }
    });

    el.analyseBtn.addEventListener("click", analyse);

    el.clearBtn.addEventListener("click", resetAll);

    // Mobile navigation
    el.navToggle.addEventListener("click", () => {
        const open = el.navLinks.classList.toggle("open");

        el.navToggle.setAttribute(
            "aria-expanded",
            String(open)
        );
    });

    el.navLinks.addEventListener("click", e => {
        if (e.target.tagName === "A") {
            el.navLinks.classList.remove("open");

            el.navToggle.setAttribute(
                "aria-expanded",
                "false"
            );
        }
    });

    updateCounter();

})();
