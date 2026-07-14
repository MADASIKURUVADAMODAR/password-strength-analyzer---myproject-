// ==========================================================================
// 1. DOM CORE SELECTION ARCHITECTURE
// ==========================================================================
const passwordInput = document.getElementById("password");
const togglePassword = document.getElementById("togglePassword");
const strengthBar = document.getElementById("strength-bar");
const strengthText = document.getElementById("strength-text");
const scoreDisplay = document.getElementById("score");
const entropyDisplay = document.getElementById("entropy");
const crackTimeDisplay = document.getElementById("crack-time");

// Rule System Policy Checklist Elements
const lengthCheck = document.getElementById("length");
const uppercaseCheck = document.getElementById("uppercase");
const lowercaseCheck = document.getElementById("lowercase");
const numberCheck = document.getElementById("number");
const symbolCheck = document.getElementById("symbol");
const repeatCheck = document.getElementById("repeat");
const commonCheck = document.getElementById("common");

// Sandbox Generator Elements
const generateBtn = document.getElementById("generate");
const generatedPasswordInput = document.getElementById("generatedPassword");
const copyBtn = document.getElementById("copy");

// Dashboard Elements Extension
const riskCardElement = document.getElementById("risk-card-element");
const riskLevelText = document.getElementById("risk-level-text");

// Composition Statistics Indicators
const statUpper = document.getElementById("stat-upper");
const statLower = document.getElementById("stat-lower");
const statNumbers = document.getElementById("stat-numbers");
const statSymbols = document.getElementById("stat-symbols");
const statUnique = document.getElementById("stat-unique");
const statRepeated = document.getElementById("stat-repeated");

// Threat Vector Elements
const heuristicStuffing = document.getElementById("heuristic-credential-stuffing");
const heuristicDictionary = document.getElementById("heuristic-dictionary-match");
const heuristicAlphabet = document.getElementById("heuristic-alphabet-sequence");
const heuristicNumber = document.getElementById("heuristic-number-sequence");
const heuristicKeyboard = document.getElementById("heuristic-keyboard-pattern");
const heuristicReuse = document.getElementById("heuristic-reuse-risk");

// Recommendations Box Layout Element
const recommendDeck = document.getElementById("recommend-list");

// Timeline Steps Elements
const timelineNodes = {
    input: document.querySelector('[data-step="input"]'),
    backend: document.querySelector('[data-step="backend"]'),
    entropy: document.querySelector('[data-step="entropy"]'),
    patterns: document.querySelector('[data-step="patterns"]'),
    dictionary: document.querySelector('[data-step="dictionary"]'),
    score: document.querySelector('[data-step="score"]'),
    recommendations: document.querySelector('[data-step="recommendations"]')
};

// Comparison Sandbox DOM Elements
const compPassA = document.getElementById("comp-pass-a");
const compPassB = document.getElementById("comp-pass-b");
const executeComparisonBtn = document.getElementById("executeComparisonBtn");
const comparisonPanel = document.getElementById("comparison-display-panel");

const compScoreA = document.getElementById("comp-score-a");
const compScoreB = document.getElementById("comp-score-b");
const compEntropyA = document.getElementById("comp-entropy-a");
const compEntropyB = document.getElementById("comp-entropy-b");
const compStrengthA = document.getElementById("comp-strength-a");
const compStrengthB = document.getElementById("comp-strength-b");
const compRiskA = document.getElementById("comp-risk-a");
const compRiskB = document.getElementById("comp-risk-b");
const compCrackA = document.getElementById("comp-crack-a");
const compCrackB = document.getElementById("comp-crack-b");
const compWinnerVerdict = document.getElementById("comp-winner-verdict");

// Download Button Trigger Element
const downloadReportBtn = document.getElementById("downloadReportBtn");

// Global Configuration for Attack Vector Timeout Trackers
let attackSequenceTimers = [];

// ==========================================================================
// 2. TELEMETRY GRAPHICAL VISUALIZATION ENGINES (CHART.JS)
// ==========================================================================
let radarChartInstance = null;
let gaugeChartInstance = null;
let distributionChartInstance = null;

function initializeTelemetryCharts() {
    // 2.1 Security Matrix Radar Radar Config Chart
    const ctxRadar = document.getElementById('radarChart').getContext('2d');
    radarChartInstance = new Chart(ctxRadar, {
        type: 'radar',
        data: {
            labels: ['Length', 'Entropy', 'Uniqueness', 'Complexity', 'Dictionary Resistance'],
            datasets: [{
                label: 'Cryptographic Attributes',
                data: [0, 0, 0, 0, 0],
                backgroundColor: 'rgba(56, 189, 248, 0.2)',
                borderColor: 'rgba(56, 189, 248, 0.8)',
                borderWidth: 2,
                pointBackgroundColor: '#38bdf8'
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                r: {
                    grid: { color: 'rgba(255, 255, 255, 0.05)' },
                    angleLines: { color: 'rgba(255, 255, 255, 0.05)' },
                    pointLabels: { color: '#9ca3af', font: { size: 10 } },
                    ticks: { display: false },
                    suggestedMin: 0,
                    suggestedMax: 100
                }
            },
            plugins: { legend: { display: false } }
        }
    });

    // 2.2 Health Gauge Configuration Chart (Doughnut Modification Model)
    const ctxGauge = document.getElementById('gaugeChart').getContext('2d');
    gaugeChartInstance = new Chart(ctxGauge, {
        type: 'doughnut',
        data: {
            labels: ['Health Score', 'System Remainder'],
            datasets: [{
                data: [0, 100],
                backgroundColor: ['#ef4444', 'rgba(255, 255, 255, 0.03)'],
                borderWidth: 0
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            rotation: -90,
            circumference: 180,
            cutout: '80%',
            plugins: {
                legend: { display: false },
                tooltip: { enabled: false }
            }
        }
    });

    // 2.3 Character Composition Distribution Bar Chart
    const ctxDist = document.getElementById('distributionChart').getContext('2d');
    distributionChartInstance = new Chart(ctxDist, {
        type: 'bar',
        data: {
            labels: ['Upper', 'Lower', 'Numbers', 'Symbols'],
            datasets: [{
                data: [0, 0, 0, 0],
                backgroundColor: ['#38bdf8', '#818cf8', '#fbbf24', '#f472b6'],
                borderRadius: 6
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                x: { grid: { display: false }, ticks: { color: '#9ca3af' } },
                y: { grid: { color: 'rgba(255,255,255,0.05)' }, ticks: { color: '#9ca3af', precision: 0 } }
            },
            plugins: { legend: { display: false } }
        }
    });
}

function updateTelemetryCharts(score, entropy, uniquePct, complexityScore, dictResistance, upper, lower, numbers, symbols) {
    if (!radarChartInstance) return;

    // Refresh Radar Core Datasets
    radarChartInstance.data.datasets[0].data = [
        Math.min(100, upper + lower + numbers + symbols * 5),
        Math.min(100, entropy * 1.2),
        uniquePct,
        complexityScore,
        dictResistance
    ];
    radarChartInstance.update();

    // Refresh Gauge Datasets color tracking seamlessly
    let gaugeColor = '#ef4444';
    if (score >= 40 && score < 80) gaugeColor = '#f59e0b';
    if (score >= 80) gaugeColor = '#10b981';

    gaugeChartInstance.data.datasets[0].data = [score, 100 - score];
    gaugeChartInstance.data.datasets[0].backgroundColor = [gaugeColor, 'rgba(255, 255, 255, 0.03)'];
    gaugeChartInstance.update();

    // Refresh Distribution Datasets
    distributionChartInstance.data.datasets[0].data = [upper, lower, numbers, symbols];
    distributionChartInstance.update();
}

// ==========================================================================
// 3. SECURE PASS TOGGLE VISIBILITY CAPABILITY
// ==========================================================================
togglePassword.addEventListener("click", () => {
    if (passwordInput.type === "password") {
        passwordInput.type = "text";
        togglePassword.innerHTML = '<i class="fa-solid fa-eye-slash"></i>';
    } else {
        passwordInput.type = "password";
        togglePassword.innerHTML = '<i class="fa-solid fa-eye"></i>';
    }
});

// ==========================================================================
// 4. MICROCHARACTER ANALYTICAL EXTRACTION UTILITIES
// ==========================================================================
function evaluateCharacterCompositionMetrics(passStr) {
    let upper = 0, lower = 0, numeric = 0, sym = 0;
    const uniqueCharsSet = new Set();

    for (let i = 0; i < passStr.length; i++) {
        const c = passStr[i];
        uniqueCharsSet.add(c);
        if (/[A-Z]/.test(c)) upper++;
        else if (/[a-z]/.test(c)) lower++;
        else if (/[0-9]/.test(c)) numeric++;
        else sym++;
    }

    const uniqueCount = uniqueCharsSet.size;
    const repeatedCount = passStr.length - uniqueCount;

    return { upper, lower, numeric, sym, uniqueCount, repeatedCount };
}

// ==========================================================================
// 5. CHRONOLOGICAL LOGGING TIMELINE DRIVER MANAGEMENT
// ==========================================================================
function updatePipelineChronographNodeState(stepKey, statusState) {
    const targetNode = timelineNodes[stepKey];
    if (!targetNode) return;

    if (statusState === "complete") {
        targetNode.classList.add("complete");
    } else {
        targetNode.classList.remove("complete");
    }
}

function clearPipelineChronographEntirely() {
    Object.keys(timelineNodes).forEach(key => {
        updatePipelineChronographNodeState(key, "reset");
    });
}

// ==========================================================================
// 6. ADVERSARIAL PENETRATION SEQUENCE TRIGGER CLUSTER
// ==========================================================================
function clearAdversarialAttackSequenceTimers() {
    attackSequenceTimers.forEach(timer => clearTimeout(timer));
    attackSequenceTimers = [];
}

function setupAdversarialSimulationUI(statusMap) {
    const simulationPanelRows = document.querySelectorAll('.sim-row');
    simulationPanelRows.forEach(row => {
        const indicator = row.querySelector('.sim-status');
        indicator.className = "sim-status status-pending";
        indicator.textContent = "STANDBY";
        row.className = "sim-row";
    });
    document.getElementById("quantum-survival-text").textContent = "Survival: Indeterminate";
}

function operationalizeAdversarialSimulationExecution(score, isCommon, crackTime, entropy) {
    clearAdversarialAttackSequenceTimers();
    
    const rows = {
        dictionary: document.querySelector('[data-vector="dictionary"]'),
        bruteforce: document.querySelector('[data-step]'), // wildcard proxy map references below directly
        brute: document.querySelector('[data-vector="v-brute"]'),
    };
    
    const vectorElementsList = [
        { key: 'dictionary', element: document.querySelector('[data-vector="dictionary"]') },
        { key: 'bruteforce', element: document.querySelector('[data-vector="bruteforce"]') },
        { key: 'rainbow', element: document.querySelector('[data-vector="rainbow"]') },
        { key: 'gpu', element: document.querySelector('[data-vector="gpu"]') },
        { key: 'ai', element: document.querySelector('[data-vector="ai"]') },
        { key: 'quantum', element: document.querySelector('[data-vector="quantum"]') }
    ];

    vectorElementsList.forEach((v) => {
        if(v.element) {
            const statusBox = v.element.querySelector('.sim-status');
            statusBox.className = "sim-status status-pending";
            statusBox.textContent = "STANDBY";
            v.element.className = "sim-row";
        }
    });

    let cumulativeTimeLag = 100;

    vectorElementsList.forEach((vectorItem, trackingIdx) => {
        if (!vectorItem.element) return;

        // Transition individual elements to running sequence sequentially
        let runningTimer = setTimeout(() => {
            vectorItem.element.className = "sim-row active-processing";
            const currentStatusElement = vectorItem.element.querySelector('.sim-status');
            currentStatusElement.className = "sim-status status-running";
            currentStatusElement.textContent = "COMPUTING";
        }, cumulativeTimeLag);
        attackSequenceTimers.push(runningTimer);

        cumulativeTimeLag += 350;

        // Finalize individual adversarial rows
        let finalizingTimer = setTimeout(() => {
            const finalStatusBox = vectorItem.element.querySelector('.sim-status');
            let resolutionIsDefended = false;

            if (vectorItem.key === 'dictionary') {
                resolutionIsDefended = !isCommon;
            } else if (vectorItem.key === 'bruteforce' || vectorItem.key === 'rainbow' || vectorItem.key === 'gpu' || vectorItem.key === 'ai') {
                resolutionIsDefended = (score >= 60);
            } else if (vectorItem.key === 'quantum') {
                resolutionIsDefended = (entropy >= 75);
            }

            if (resolutionIsDefended) {
                vectorItem.element.className = "sim-row defended";
                finalStatusBox.className = "sim-status status-passed";
                finalStatusBox.textContent = "SECURE";
                if (vectorItem.key === 'quantum') {
                    document.getElementById("quantum-survival-text").textContent = `Survival: ${crackTime}`;
                }
            } else {
                vectorItem.element.className = "sim-row breached";
                finalStatusBox.className = "sim-status status-failed";
                finalStatusBox.textContent = "BREACHED";
                if (vectorItem.key === 'quantum') {
                    document.getElementById("quantum-survival-text").textContent = "Survival: Instant Compromise";
                }
            }
        }, cumulativeTimeLag);
        attackSequenceTimers.push(finalizingTimer);
        
        cumulativeTimeLag += 150;
    });
}

// ==========================================================================
// 7. CARD-STYLE MITIGATION ADVISORY GENERATOR ENGINE
// ==========================================================================
function structureMitigationAdvisoryCards(recommendationsArray, compositionObject, analysisHeuristics) {
    recommendDeck.innerHTML = "";
    
    if (recommendationsArray.length === 0 || (recommendationsArray.length === 1 && recommendationsArray[0] === "Excellent password.")) {
        recommendDeck.innerHTML = `
            <div class="recommend-card-item priority-excellent">
                <div class="rec-meta-header">
                    <span class="rec-problem-title"><i class="fa-solid fa-circle-check"></i> Robust Defensive Configuration Verified</span>
                    <span class="rec-priority-badge">Excellent</span>
                </div>
                <p class="rec-danger-desc">No outstanding operational vulnerability footprints located inside the architecture tracking limits.</p>
                <div class="rec-solution-desc"><strong>Remediation Strategy:</strong> Maintain current storage protocols. Rotate keys periodically per enterprise operational criteria standards.</div>
            </div>`;
        return;
    }

    if (recommendationsArray.length === 1 && recommendationsArray[0] === "Enter a password to begin analysis.") {
        recommendDeck.innerHTML = `
            <div class="placeholder-recommendation-card">
                <p>Awaiting security data feed input to activate tactical advisory matrix card layout engine...</p>
            </div>`;
        return;
    }

    recommendationsArray.forEach(recommendationText => {
        let problemStatement = "Cryptographic Vulnerability Discovered";
        let dangerDeclaration = "Exposes tactical validation checkpoints to active automated offline credential cracking harvesting.";
        let strategicSolution = recommendationText;
        let categoricalPriorityClass = "priority-medium";
        let customPriorityText = "Medium Priority";

        if (recommendationText.includes("compromised") || recommendationText.includes("unique phrase")) {
            problemStatement = "Known Compromised Token Found";
            dangerDeclaration = "This sequence exists within global historical corporate lists, ensuring instant clearance via credential stuffing tools.";
            categoricalPriorityClass = "priority-high";
            customPriorityText = "CRITICAL PRIORITY";
        } else if (recommendationText.includes("length") || recommendationText.includes("12 characters")) {
            problemStatement = "Insufficient Geometric Token Space";
            dangerDeclaration = "Low-length combinations severely bound systemic search boundaries during custom cluster multi-threaded iterations.";
            categoricalPriorityClass = "priority-high";
            customPriorityText = "HIGH PRIORITY";
        } else if (recommendationText.includes("alphabetical sequences") || recommendationText.includes("numbers sequences") || recommendationText.includes("keyboard patterns")) {
            problemStatement = "Spatial Context / Predictable Layout Traversal";
            dangerDeclaration = "Heuristic dictionaries systematically sweep adjacent physical keys early within structural pass variations matrices.";
            categoricalPriorityClass = "priority-medium";
            customPriorityText = "MEDIUM PRIORITY";
        } else if (recommendationText.includes("plain or partial dictionary words")) {
            problemStatement = "Plain English Lexicon Matching Substrings";
            dangerDeclaration = "Hybrid mutation processors combine basic text dictionaries quickly with localized common variations patterns.";
            categoricalPriorityClass = "priority-high";
            customPriorityText = "HIGH PRIORITY";
        } else if (recommendationText.includes("uppercase") || recommendationText.includes("lowercase") || recommendationText.includes("numeric") || recommendationText.includes("special characters")) {
            problemStatement = "Homogeneous Complexity Profile";
            dangerDeclaration = "Failing to mix character ranges drastically limits calculated entropy calculations.";
            categoricalPriorityClass = "priority-low";
            customPriorityText = "LOW PRIORITY";
        }

        const compositeCardHtmlElement = document.createElement('div');
        compositeCardHtmlElement.className = `recommend-card-item ${categoricalPriorityClass}`;
        compositeCardHtmlElement.innerHTML = `
            <div class="rec-meta-header">
                <span class="rec-problem-title"><i class="fa-solid fa-triangle-exclamation"></i> ${problemStatement}</span>
                <span class="rec-priority-badge">${customPriorityText}</span>
            </div>
            <p class="rec-danger-desc"><strong>Threat Risk Vector:</strong> ${dangerDeclaration}</p>
            <div class="rec-solution-desc"><strong>Defensive Countermeasure:</strong> ${strategicSolution}</div>
        `;
        recommendDeck.appendChild(compositeCardHtmlElement);
    });
}

// ==========================================================================
// 8. LIVE DATA PIPELINE PIPELINE CAPTURE SYNCHRONIZATION
// ==========================================================================
passwordInput.addEventListener("input", async () => {
    const targetedPasswordValue = passwordInput.value;
    
    // Clear Processing Framework if empty string sequence evaluated
    if (targetedPasswordValue.length === 0) {
        strengthBar.style.width = "0%";
        strengthText.innerHTML = "Strength Metric: Operational Standby";
        scoreDisplay.innerHTML = "0 / 100";
        entropyDisplay.innerHTML = "0.00 bits";
        crackTimeDisplay.innerHTML = "Unknown";
        
        riskCardElement.className = "metric-card risk-level-card";
        riskLevelText.textContent = "UNDETERMINED";

        // Reset Checkbox elements seamlessly
        const resettingCheckboxes = [lengthCheck, uppercaseCheck, lowercaseCheck, numberCheck, symbolCheck, repeatCheck, commonCheck];
        resettingCheckboxes.forEach(elementItem => {
            elementItem.className = "";
            elementItem.querySelector('i').className = "fa-solid fa-circle-minus status-icon";
        });

        // Reset compositional fields
        const zeroesCounters = [statUpper, statLower, statNumbers, statSymbols, statUnique, statRepeated];
        zeroesCounters.forEach(cnt => cnt.textContent = "0");

        // Clear threat matrix blocks
        const threatBadges = document.querySelectorAll('.risk-matrix-item .risk-badge');
        threatBadges.forEach(b => {
            b.className = "risk-badge badge-neutral";
            b.textContent = "STANDBY";
        });

        clearPipelineChronographEntirely();
        clearAdversarialAttackSequenceTimers();
        setupAdversarialSimulationUI();

        updateTelemetryCharts(0, 0, 0, 0, 0, 0, 0, 0, 0);
        structureMitigationAdvisoryCards(["Enter a password to begin analysis."], {}, {});
        return;
    }

    // Step 1 Trigger on Timeline: Token Received
    clearPipelineChronographEntirely();
    updatePipelineChronographNodeState("input", "complete");

    // Perform Local Composition Analysis simultaneously
    const metricsResult = evaluateCharacterCompositionMetrics(targetedPasswordValue);
    statUpper.textContent = metricsResult.upper;
    statLower.textContent = metricsResult.lower;
    statNumbers.textContent = metricsResult.numeric;
    statSymbols.textContent = metricsResult.sym;
    statUnique.textContent = metricsResult.uniqueCount;
    statRepeated.textContent = metricsResult.repeatedCount;

    // Timeline Step 2: Backend Communications Query Initiated
    updatePipelineChronographNodeState("backend", "complete");

    try {
        const networkPayloadResponse = await fetch("http://127.0.0.1:8000/analyze", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ password: targetedPasswordValue })
        });

        if (!networkPayloadResponse.ok) throw new Error("Infrastructure Communication Anomaly.");

        const operationalPayloadData = await networkPayloadResponse.json();
        const analysis = operationalPayloadData.analysis;
        const recommendations = operationalPayloadData.recommendations;

        // Process Timeline Nodes Sequential Completion
        if (analysis.entropy > 0) updatePipelineChronographNodeState("entropy", "complete");
        if (analysis.heuristics) updatePipelineChronographNodeState("patterns", "complete");
        if (analysis.checks) updatePipelineChronographNodeState("dictionary", "complete");
        updatePipelineChronographNodeState("score", "complete");
        updatePipelineChronographNodeState("recommendations", "complete");

        // Update core text indicators
        scoreDisplay.innerHTML = `${analysis.score} / 100`;
        entropyDisplay.innerHTML = `${analysis.entropy.toFixed(2)} bits`;
        crackTimeDisplay.innerHTML = analysis.crack_time;

        // Map Calculated Strategic Risk Tiers
        riskCardElement.className = "metric-card risk-level-card";
        if (analysis.score < 40) {
            riskLevelText.textContent = "CRITICAL RISK";
            riskCardElement.classList.add("risk-state-high");
            strengthText.innerHTML = "Strength Metric: Vulnerable Core Definition";
            strengthBar.style.width = "25%";
            strengthBar.style.background = "#ef4444";
        } else if (analysis.score < 80) {
            riskLevelText.textContent = "ELEVATED THREAT";
            riskCardElement.classList.add("risk-state-medium");
            strengthText.innerHTML = "Strength Metric: Moderate Production Resiliency";
            strengthBar.style.width = "60%";
            strengthBar.style.background = "#f59e0b";
        } else {
            riskLevelText.textContent = "MINIMAL RESIDUAL RISK";
            riskCardElement.classList.add("risk-state-low");
            strengthText.innerHTML = "Strength Metric: Hardened Hardened Shell Guard";
            strengthBar.style.width = "100%";
            strengthBar.style.background = "#10b981";
        }

        // Apply Policy Checkboxes Status Icon Shifts
        const toggleCheckState = (domObj, BooleanPassFlag) => {
            const structuralIcon = domObj.querySelector('i');
            if (BooleanPassFlag) {
                domObj.className = "pass";
                structuralIcon.className = "fa-solid fa-circle-check status-icon";
            } else {
                domObj.className = "fail";
                structuralIcon.className = "fa-solid fa-circle-xmark status-icon";
            }
        };

        toggleCheckState(lengthCheck, analysis.checks.length);
        toggleCheckState(uppercaseCheck, analysis.checks.uppercase);
        toggleCheckState(lowercaseCheck, analysis.checks.lowercase);
        toggleCheckState(numberCheck, analysis.checks.number);
        toggleCheckState(symbolCheck, analysis.checks.symbol);
        toggleCheckState(repeatCheck, analysis.checks.repeated);
        toggleCheckState(commonCheck, analysis.checks.common);

        // Map Threat Profile Matrix Badges
        const resolveThreatBadgeStyle = (domItem, isActiveThreatFlag) => {
            if (isActiveThreatFlag) {
                domItem.className = "risk-badge badge-threat";
                domItem.textContent = "THREAT INFESTED";
            } else {
                domItem.className = "risk-badge badge-clear";
                domItem.textContent = "MITIGATED CLEAR";
            }
        };

        resolveThreatBadgeStyle(heuristicStuffing.querySelector('.risk-badge'), !analysis.checks.common);
        resolveThreatBadgeStyle(heuristicDictionary.querySelector('.risk-badge'), analysis.heuristics.dictionary_word);
        resolveThreatBadgeStyle(heuristicAlphabet.querySelector('.risk-badge'), analysis.heuristics.sequential_alphabet);
        resolveThreatBadgeStyle(heuristicNumber.querySelector('.risk-badge'), analysis.heuristics.sequential_number);
        resolveThreatBadgeStyle(heuristicKeyboard.querySelector('.risk-badge'), analysis.heuristics.keyboard_pattern);
        resolveThreatBadgeStyle(heuristicReuse.querySelector('.risk-badge'), targetedPasswordValue.length < 8);

        // Calculate dynamic properties to populate radar calculations cleanly
        const calculatedUniquenessPct = targetedPasswordValue.length > 0 ? Math.round((metricsResult.uniqueCount / targetedPasswordValue.length) * 100) : 0;
        let calculatedComplexityScore = 0;
        if (metricsResult.upper > 0) calculatedComplexityScore += 25;
        if (metricsResult.lower > 0) calculatedComplexityScore += 25;
        if (metricsResult.numeric > 0) calculatedComplexityScore += 25;
        if (metricsResult.sym > 0) calculatedComplexityScore += 25;

        let calculatedDictResistance = 100;
        if (analysis.heuristics.dictionary_word) calculatedDictResistance -= 40;
        if (!analysis.checks.common) calculatedDictResistance = 0;

        // Synchronize Charts & Custom Cards Layout Engines
        updateTelemetryCharts(
            analysis.score,
            analysis.entropy,
            calculatedUniquenessPct,
            calculatedComplexityScore,
            calculatedDictResistance,
            metricsResult.upper,
            metricsResult.lower,
            metricsResult.numeric,
            metricsResult.sym
        );

        structureMitigationAdvisoryCards(recommendations, metricsResult, analysis.heuristics);
        
        // Operationalize Simulation
        operationalizeAdversarialSimulationExecution(analysis.score, !analysis.checks.common, analysis.crack_time, analysis.entropy);

    } catch (err) {
        console.error("Critical analytical integration fault detected:", err);
    }
});

// ==========================================================================
// 9. HIGH ENTROPY PASSWORD SYNTHESIS GENERATOR SANDBOX
// ==========================================================================
generateBtn.addEventListener("click", () => {
    const upperPool = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const lowerPool = "abcdefghijklmnopqrstuvwxyz";
    const numericPool = "0123456789";
    const specialPool = "!@#$%^&*()_+?><{}[]~-";

    let characterAccumulator = "";
    characterAccumulator += upperPool[Math.floor(Math.random() * upperPool.length)];
    characterAccumulator += lowerPool[Math.floor(Math.random() * lowerPool.length)];
    characterAccumulator += numericPool[Math.floor(Math.random() * numericPool.length)];
    characterAccumulator += specialPool[Math.floor(Math.random() * specialPool.length)];

    const consolidatedPool = upperPool + lowerPool + numericPool + specialPool;
    const randomizedTargetLength = Math.floor(Math.random() * 5) + 18; // Generates between 18-22 spaces

    while (characterAccumulator.length < randomizedTargetLength) {
        characterAccumulator += consolidatedPool[Math.floor(Math.random() * consolidatedPool.length)];
    }

    // Scramble output buffer cleanly
    const finalScrambledArray = characterAccumulator.split('').sort(() => Math.random() - 0.5).join('');
    generatedPasswordInput.value = finalScrambledArray;
});

// Clipboard management mechanism
copyBtn.addEventListener("click", () => {
    if (!generatedPasswordInput.value) return;

    navigator.clipboard.writeText(generatedPasswordInput.value)
        .then(() => {
            copyBtn.innerText = "COPIED";
            copyBtn.style.color = "#10b981";
            setTimeout(() => {
                copyBtn.innerText = "COPY";
                copyBtn.style.color = "";
            }, 1500);
        })
        .catch(() => {
            copyBtn.innerText = "FAIL";
        });
});

// ==========================================================================
// 10. COMPARATIVE TARGET ANALYSIS EVALUATION FRAMEWORK
// ==========================================================================
async function captureAnalysisPayloadDirectly(passwordValueString) {
    if (!passwordValueString) return { score: 0, entropy: 0, strength: "Empty", crack_time: "Immediate", risk: "HIGH", isCommon: true };
    try {
        const resp = await fetch("http://127.0.0.1:8000/analyze", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ password: passwordValueString })
        });
        if (!resp.ok) return null;
        const out = await resp.json();
        
        let calculatedRiskString = "LOW RISK";
        if (out.analysis.score < 40) calculatedRiskString = "CRITICAL RISK";
        else if (out.analysis.score < 80) calculatedRiskString = "ELEVATED THREAT";

        return {
            score: out.analysis.score,
            entropy: out.analysis.entropy,
            strength: out.analysis.strength,
            crack_time: out.analysis.crack_time,
            risk: calculatedRiskString
        };
    } catch {
        return null;
    }
}

executeComparisonBtn.addEventListener("click", async () => {
    const stringA = compPassA.value;
    const stringB = compPassB.value;

    if (!stringA && !stringB) return;

    comparisonPanel.style.display = "block";
    
    compWinnerVerdict.textContent = "Querying internal security framework modules...";

    const resultsA = await captureAnalysisPayloadDirectly(stringA);
    const resultsB = await captureAnalysisPayloadDirectly(stringB);

    if (!resultsA || !resultsB) {
        compWinnerVerdict.textContent = "Error executing analysis queries.";
        return;
    }

    // Bind parameters dynamically to comparative matrix rows
    compScoreA.textContent = `${resultsA.score} / 100`;
    compScoreB.textContent = `${resultsB.score} / 100`;
    compEntropyA.textContent = `${resultsA.entropy.toFixed(2)} bits`;
    compEntropyB.textContent = `${resultsB.entropy.toFixed(2)} bits`;
    compStrengthA.textContent = resultsA.strength;
    compStrengthB.textContent = BagvalueOfText(resultsB.strength);
    compStrengthB.textContent = resultsB.strength;
    compRiskA.textContent = resultsA.risk;
    compRiskB.textContent = resultsB.risk;
    compCrackA.textContent = resultsA.crack_time;
    compCrackB.textContent = resultsB.crack_time;

    function BagvalueOfText(v){ return v?v:"-"; }

    // Resolve final verdict structural winner selection
    if (resultsA.score > resultsB.score) {
        compWinnerVerdict.innerHTML = `<span style="color:#10b981;"><i class="fa-solid fa-trophy"></i> Token ALPHA Demonstrates Architectural Dominance</span>`;
    } else if (resultsB.score > resultsA.score) {
        compWinnerVerdict.innerHTML = `<span style="color:#10b981;"><i class="fa-solid fa-trophy"></i> Token BETA Demonstrates Architectural Dominance</span>`;
    } else {
        if (resultsA.entropy > resultsB.entropy) {
            compWinnerVerdict.innerHTML = `<span style="color:#10b981;"><i class="fa-solid fa-trophy"></i> Alpha Wins on Deeper Entropy Calculations Matrix</span>`;
        } else if (resultsB.entropy > resultsA.entropy) {
            compWinnerVerdict.innerHTML = `<span style="color:#10b981;"><i class="fa-solid fa-trophy"></i> Beta Wins on Deeper Entropy Calculations Matrix</span>`;
        } else {
            compWinnerVerdict.textContent = "Both authentication string structures possess mathematically identical security value properties.";
        }
    }
});

// ==========================================================================
// 11. DOWNLOADABLE CRYPTOGRAPHIC INTELLIGENCE PDF EXPORT (HTML2PDF)
// ==========================================================================
downloadReportBtn.addEventListener("click", () => {
    const targetElementToCapture = document.getElementById("dashboard-print-area");
    
    const optimizationSetupOptions = {
        margin:       [10, 10, 10, 10],
        filename:     `VaultTech_Password_Intelligence_Report_${new Date().toISOString().slice(0,10)}.pdf`,
        image:        { type: 'jpeg', quality: 0.98 },
        html2canvas:  { scale: 2, useCORS: true, backgroundColor: '#030712' },
        jsPDF:        { unit: 'mm', format: 'a3', orientation: 'portrait' }
    };

    downloadReportBtn.innerText = "COMPILING REPORT CORRELATION MATRIX...";
    
    html2pdf().set(optimizationSetupOptions).from(targetElementToCapture).save().then(() => {
        downloadReportBtn.innerHTML = `<i class="fa-solid fa-file-pdf"></i> Export Cryptographic Intelligence Report (PDF)`;
    }).catch(err => {
        console.error("PDF engine failure:", err);
        downloadReportBtn.innerText = "EXPORT FAULT OCCURRED";
    });
});

// ==========================================================================
// 12. RUNTIME TELEMETRY SYSTEM INITIALIZATION BOOTSTRAPPER
// ==========================================================================
document.addEventListener("DOMContentLoaded", () => {
    initializeTelemetryCharts();
    setupAdversarialSimulationUI();
});