(() => {
  "use strict";

  const UI_STRINGS = {
    en: {
      appTitle: "NammaShield",
      appSubtitle: "Check SMS & WhatsApp messages in Kannada, Kanglish, English & Hindi",
      langLabel: "Language:",
      textSizeLabel: "Text Size:",
      step1Title: "Paste or Type the Suspicious Message",
      step1Helper:
        "Got a message on SMS or WhatsApp asking to click a link, pay a bill, or share OTP? Paste it below to check if it is safe.",
      pasteBtn: "Paste Message",
      pasteShotBtn: "Paste Screenshot",
      uploadShotBtn: "Upload Screenshot",
      screenshotAttachedTitle: "Screenshot attached — ready to check!",
      removeShotBtn: "Remove Screenshot",
      extractedTextTitle: "📷 Text Read From Your Screenshot",
      screenshotPastedOk: "Screenshot added! Now tap the big red button below to check it.",
      screenshotPasteGuide: "Press Ctrl+V to paste a copied screenshot anywhere here, or tap 'Upload Screenshot'.",
      screenshotInvalidType: "Please choose an image screenshot (PNG, JPG, WEBP, or GIF).",
      voiceBtn: "Speak Message",
      voiceListening: "Listening... Speak now",
      clearBtn: "Clear",
      textareaLabel: "Message to check",
      placeholder:
        "Paste message here... Example: ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಖಾತೆ ಬ್ಲಾಕ್ ಆಗಿದೆ or Nimma BESCOM bill katilla...",
      checkBtn: "Check If This Message Is Safe",
      checkingBtn: "Checking Message...",
      samplesTitle: "Try a sample message:",
      riskScoreLabel: "Risk Score:",
      detectedLangLabel: "Detected:",
      analysisModeLabel: "Mode:",
      aiToggleLabel: "✨ AI Deep Check (higher accuracy for mixed languages)",
      aiInsightTitle: "✨ AI Second Opinion",
      listenBtn: "Listen / Read Aloud",
      stopListenBtn: "Stop Listening",
      whyFlaggedTitle: "Why we gave this result",
      nextStepsTitle: "What you should do now",
      highlightedTitle: "Suspicious words & links found in the message",
      highlightExplainTitle: "Why each highlighted word or link is harmful:",
      helplineTitle: "Need Help or Lost Money?",
      helplineDesc:
        "Never share OTP, UPI PIN, or install apps like AnyDesk when someone calls you. If you suspect fraud or lost money, call the National Cyber Crime Helpline right away:",
      helplineTag: "24×7 Toll-Free",
      historyTitle: "Recent Checks on This Device",
      clearHistoryBtn: "Clear History",
      footerNote:
        "NammaShield checks messages for common scam signs. When in doubt, always ask a trusted family member or visit your bank branch.",
      footerCredit:
        "AI Deep Check powered by Google Gemini API (gemini-2.5-flash) & NammaShield Multilingual Rule Engine.",
      emptyMessageError: "Please paste or type a message first, or tap one of the sample messages below.",
      pasteFailedError:
        "Could not paste automatically. Please long-press inside the white box and tap 'Paste'.",
      pastedOk: "Message pasted! Now tap the big red button below to check it.",
      noRedFlags: "No common scam words or dangerous links were found in this message.",
      serverError: "Could not reach the checker service. Please make sure the backend server is running.",
    },
    kn: {
      appTitle: "ನಮ್ಮ ಶೀಲ್ಡ್ (NammaShield)",
      appSubtitle: "ಕನ್ನಡ, ಕಂಗ್ಲಿಷ್, ಇಂಗ್ಲಿಷ್ ಮತ್ತು ಹಿಂದಿ ಸಂದೇಶಗಳು ಸುರಕ್ಷಿತವೇ ಎಂದು ಪರಿಶೀಲಿಸಿ",
      langLabel: "ಭಾಷೆ:",
      textSizeLabel: "ಅಕ್ಷರದ ಗಾತ್ರ:",
      step1Title: "ಅನುಮಾನಾಸ್ಪದ ಸಂದೇಶವನ್ನು ಇಲ್ಲಿ ಹಾಕಿ (Paste / Type)",
      step1Helper:
        "ನಿಮ್ಮ ಮೊಬೈಲ್‌ಗೆ ಬಂದ SMS ಅಥವಾ WhatsApp ಸಂದೇಶದಲ್ಲಿ ಲಿಂಕ್ ಒತ್ತಲು, ಹಣ ಕಳುಹಿಸಲು ಅಥವಾ OTP ಕೇಳಿದ್ದಾರೆಯೇ? ಕೆಳಗೆ ಹಾಕಿ ಪರೀಕ್ಷಿಸಿ.",
      pasteBtn: "ಪೇಸ್ಟ್ ಮಾಡಿ (Paste)",
      pasteShotBtn: "ಸ್ಕ್ರೀನ್‌ಶಾಟ್ ಪೇಸ್ಟ್ ಮಾಡಿ",
      uploadShotBtn: "ಸ್ಕ್ರೀನ್‌ಶಾಟ್ ಅಪ್‌ಲೋಡ್ ಮಾಡಿ",
      screenshotAttachedTitle: "ಸ್ಕ್ರೀನ್‌ಶಾಟ್ ಸೇರಿಸಲಾಗಿದೆ — ಪರಿಶೀಲಿಸಲು ಸಿದ್ಧ!",
      removeShotBtn: "ಸ್ಕ್ರೀನ್‌ಶಾಟ್ ತೆಗೆಯಿರಿ",
      extractedTextTitle: "📷 ನಿಮ್ಮ ಸ್ಕ್ರೀನ್‌ಶಾಟ್‌ನಿಂದ ಓದಿದ ಪಠ್ಯ",
      screenshotPastedOk: "ಸ್ಕ್ರೀನ್‌ಶಾಟ್ ಸೇರಿಸಲಾಗಿದೆ! ಈಗ ಕೆಳಗಿನ ಕೆಂಪು ಬಟನ್ ಒತ್ತಿ ಪರಿಶೀಲಿಸಿ.",
      screenshotPasteGuide: "ಕಾಪಿ ಮಾಡಿದ ಸ್ಕ್ರೀನ್‌ಶಾಟ್ ಹಾಕಲು Ctrl+V ಒತ್ತಿ, ಅಥವಾ 'ಸ್ಕ್ರೀನ್‌ಶಾಟ್ ಅಪ್‌ಲೋಡ್ ಮಾಡಿ' ಒತ್ತಿ.",
      screenshotInvalidType: "ದಯವಿಟ್ಟು PNG, JPG, WEBP ಅಥವಾ GIF ಚಿತ್ರವನ್ನು ಆಯ್ಕೆಮಾಡಿ.",
      voiceBtn: "ಮಾತನಾಡಿ ಹೇಳಿ",
      voiceListening: "ಕೇಳಿಸಿಕೊಳ್ಳುತ್ತಿದೆ... ಈಗ ಮಾತನಾಡಿ",
      clearBtn: "ಅಳಿಸಿ (Clear)",
      textareaLabel: "ಪರಿಶೀಲಿಸಬೇಕಾದ ಸಂದೇಶ",
      placeholder:
        "ಇಲ್ಲಿ ಸಂದೇಶವನ್ನು ಪೇಸ್ಟ್ ಮಾಡಿ ಅಥವಾ ಟೈಪ್ ಮಾಡಿ... ಉದಾ: ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಖಾತೆ ಬ್ಲಾಕ್ ಆಗಿದೆ...",
      checkBtn: "ಈ ಸಂದೇಶ ಸುರಕ್ಷಿತವೇ ಪರಿಶೀಲಿಸಿ",
      checkingBtn: "ಪರಿಶೀಲಿಸಲಾಗುತ್ತಿದೆ...",
      samplesTitle: "ಉದಾಹರಣೆ ಸಂದೇಶಗಳನ್ನು ಒತ್ತಿ ಪರೀಕ್ಷಿಸಿ:",
      riskScoreLabel: "ಅಪಾಯದ ಮಟ್ಟ:",
      detectedLangLabel: "ಗುರುತಿಸಿದ ಭಾಷೆ:",
      analysisModeLabel: "ವಿಧಾನ:",
      aiToggleLabel: "✨ AI ಆಳವಾದ ಪರಿಶೀಲನೆ (ಹೆಚ್ಚಿನ ನಿಖರತೆಗಾಗಿ)",
      aiInsightTitle: "✨ AI ವಿಶ್ಲೇಷಣೆ (AI Second Opinion)",
      listenBtn: "ಕೇಳಿಸಿಕೊಳ್ಳಿ (Read Aloud)",
      stopListenBtn: "ನಿಲ್ಲಿಸಿ (Stop)",
      whyFlaggedTitle: "ನಾವು ಈ ಫಲಿತಾಂಶ ಏಕೆ ನೀಡಿದ್ದೇವೆ?",
      nextStepsTitle: "ನೀವು ಈಗ ಏನು ಮಾಡಬೇಕು?",
      highlightedTitle: "ಸಂದೇಶದಲ್ಲಿ ಕಂಡುಬಂದ ಅನುಮಾನಾಸ್ಪದ ಪದಗಳು ಮತ್ತು ಲಿಂಕ್‌ಗಳು",
      highlightExplainTitle: "ಹೈಲೈಟ್ ಮಾಡಿದ ಪದಗಳು / ಲಿಂಕ್‌ಗಳು ಏಕೆ ಅಪಾಯಕಾರಿ:",
      helplineTitle: "ಸಹಾಯ ಬೇಕೇ ಅಥವಾ ಹಣ ಕಳೆದುಕೊಂಡಿದ್ದೀರಾ?",
      helplineDesc:
        "ಯಾರೇ ಕರೆ ಮಾಡಿದರೂ OTP, UPI PIN ಹೇಳಬೇಡಿ ಮತ್ತು AnyDesk ಆ್ಯಪ್ ಹಾಕಬೇಡಿ. ವಂಚನೆಯಾಗಿದ್ದರೆ ತಕ್ಷಣ ರಾಷ್ಟ್ರೀಯ ಸೈಬರ್ ಕ್ರೈಂ ಸಹಾಯವಾಣಿಗೆ ಕರೆ ಮಾಡಿ:",
      helplineTag: "24×7 ಉಚಿತ ಕರೆ",
      historyTitle: "ಇತ್ತೀಚೆಗೆ ಪರಿಶೀಲಿಸಿದ ಸಂದೇಶಗಳು",
      clearHistoryBtn: "ಇತಿಹಾಸ ಅಳಿಸಿ",
      footerNote:
        "ನಮ್ಮ ಶೀಲ್ಡ್ (NammaShield) ಸಂದೇಶದಲ್ಲಿರುವ ವಂಚನೆಯ ಲಕ್ಷಣಗಳನ್ನು ತೋರಿಸುತ್ತದೆ. ಅನುಮಾನವಿದ್ದರೆ ಯಾವಾಗಲೂ ಮನೆಯವರನ್ನು ಅಥವಾ ಬ್ಯಾಂಕ್ ಸಿಬ್ಬಂದಿಯನ್ನು ಕೇಳಿ.",
      footerCredit:
        "Google Gemini API (gemini-2.5-flash) ಮತ್ತು ನಮ್ಮ ಶೀಲ್ಡ್ (NammaShield) ಬಹುಭಾಷಾ ಸುರಕ್ಷತಾ ಎಂಜಿನ್‌ನಿಂದ ಚಾಲಿತ.",
      emptyMessageError:
        "ದಯವಿಟ್ಟು ಮೊದಲು ಸಂದೇಶವನ್ನು ಇಲ್ಲಿ ಹಾಕಿ, ಅಥವಾ ಕೆಳಗಿನ ಉದಾಹರಣೆಗಳಲ್ಲಿ ಒಂದನ್ನು ಒತ್ತಿ.",
      pasteFailedError:
        "ಸ್ವಯಂಚಾಲಿತವಾಗಿ ಪೇಸ್ಟ್ ಆಗಲಿಲ್ಲ. ದಯವಿಟ್ಟು ಬಿಳಿ ಬಾಕ್ಸ್ ಒಳಗೆ ಒತ್ತಿ ಹಿಡಿದು 'Paste' ಆಯ್ಕೆಮಾಡಿ.",
      pastedOk: "ಸಂದೇಶ ಪೇಸ್ಟ್ ಆಗಿದೆ! ಈಗ ಕೆಳಗಿನ ಕೆಂಪು ಬಟನ್ ಒತ್ತಿ ಪರಿಶೀಲಿಸಿ.",
      noRedFlags: "ಈ ಸಂದೇಶದಲ್ಲಿ ಸಾಮಾನ್ಯ ವಂಚನೆಯ ಪದಗಳು ಅಥವಾ ಅಪಾಯಕಾರಿ ಲಿಂಕ್‌ಗಳು ಕಂಡುಬಂದಿಲ್ಲ.",
      serverError: "ಸರ್ವರ್ ಸಂಪರ್ಕಿಸಲು ಸಾಧ್ಯವಾಗಲಿಲ್ಲ. ದಯವಿಟ್ಟು ಬ್ಯಾಕ್‌ಎಂಡ್ ಸರ್ವರ್ ಚಾಲನೆಯಲ್ಲಿದೆಯೇ ನೋಡಿ.",
    },
    kanglish: {
      appTitle: "NammaShield",
      appSubtitle: "Kannada, Kanglish, English mattu Hindi message safe aa anta check madi",
      langLabel: "Bhashe:",
      textSizeLabel: "Text Size:",
      step1Title: "Message na Illi Paste athava Type Madi",
      step1Helper:
        "Nimge SMS athava WhatsApp nalli link click madalu, bill kattalu athava OTP keluva message bandideya? Kelage paste madi check madi.",
      pasteBtn: "Paste Madi",
      pasteShotBtn: "Paste Screenshot",
      uploadShotBtn: "Upload Screenshot",
      screenshotAttachedTitle: "Screenshot attach aagide — check madalu ready!",
      removeShotBtn: "Screenshot Tegeyiri",
      extractedTextTitle: "📷 Screenshot Inda Odida Text",
      screenshotPastedOk: "Screenshot add aagide! Eega kelagina red button ottiri.",
      screenshotPasteGuide: "Copy madida screenshot hakalu Ctrl+V ottiri, athava 'Upload Screenshot' ottiri.",
      screenshotInvalidType: "Dayavittu PNG, JPG, WEBP athava GIF photo select madi.",
      voiceBtn: "Maatadi Heli",
      voiceListening: "Keluttide... Eega maatadi",
      clearBtn: "Clear Madi",
      textareaLabel: "Check maduva message",
      placeholder:
        "Illi message paste athava type madi... Example: Nimma BESCOM bill katilla...",
      checkBtn: "Ee Message Safe Aa Anta Check Madi",
      checkingBtn: "Check Maduttide...",
      samplesTitle: "Ondu sample message try madi:",
      riskScoreLabel: "Risk Score:",
      detectedLangLabel: "Language:",
      analysisModeLabel: "Mode:",
      aiToggleLabel: "✨ AI Deep Check (Jasti accuracy ge)",
      aiInsightTitle: "✨ AI Abhipraya (AI Second Opinion)",
      listenBtn: "Keli (Read Aloud)",
      stopListenBtn: "Nillisi (Stop)",
      whyFlaggedTitle: "Naavu ee result yake kottideve?",
      nextStepsTitle: "Neevu eega enu madabeku?",
      highlightedTitle: "Message nalli sikka suspicious words mattu links",
      highlightExplainTitle: "Highlight madida words / links yake dangerous:",
      helplineTitle: "Sahaya Beka athava Hana Hogideya?",
      helplineDesc:
        "Yaru call madidaru OTP, UPI PIN helabedi mattu AnyDesk app install madabedi. Scam aagiddare takshana Cyber Crime Helpline ge call madi:",
      helplineTag: "24×7 Free Call",
      historyTitle: "Recent Checks",
      clearHistoryBtn: "History Clear Madi",
      footerNote:
        "NammaShield scam signs check madutte. Doubt iddare yavagalu maneyavarannu athava bank branch nalli keli.",
      footerCredit:
        "AI Deep Check powered by Google Gemini API (gemini-2.5-flash) & NammaShield Multilingual Rule Engine.",
      emptyMessageError:
        "Dayavittu modalu message illi paste madi, athava kelagina sample button ottiri.",
      pasteFailedError:
        "Automatic paste aaglilla. White box olage long-press madi 'Paste' ottiri.",
      pastedOk: "Message paste aagide! Eega kelagina red button ottiri.",
      noRedFlags: "Ee message nalli yavude common scam words athava dangerous links siglilla.",
      serverError: "Server connect aaglilla. Backend server run aaguttideya check madi.",
    },
  };

  const state = {
    lang: localStorage.getItem("sc_lang") || "en",
    fontSize: localStorage.getItem("sc_font_size") || "large",
    samples: [],
    lastResult: null,
    lastMessage: "",
    history: JSON.parse(localStorage.getItem("sc_history") || "[]"),
    speaking: false,
    voices: [],
    currentUtterance: null,
    speechWatchdog: null,
    screenshotBase64: "",
    screenshotMime: "",
    screenshotName: "",
  };

  // DOM Elements
  const inputCard = document.querySelector(".input-card");
  const messageInput = document.getElementById("message-input");
  const pasteBtn = document.getElementById("paste-btn");
  const pasteShotBtn = document.getElementById("paste-shot-btn");
  const uploadShotBtn = document.getElementById("upload-shot-btn");
  const screenshotInput = document.getElementById("screenshot-input");
  const screenshotPreviewBox = document.getElementById("screenshot-preview-box");
  const screenshotPreviewImg = document.getElementById("screenshot-preview-img");
  const screenshotMetaText = document.getElementById("screenshot-meta-text");
  const removeShotBtn = document.getElementById("remove-shot-btn");
  const voiceBtn = document.getElementById("voice-btn");
  const clearBtn = document.getElementById("clear-btn");
  const analyzeBtn = document.getElementById("analyze-btn");
  const statusBanner = document.getElementById("status-banner");
  const samplesList = document.getElementById("samples-list");

  const resultSection = document.getElementById("result-section");
  const verdictBanner = document.getElementById("verdict-banner");
  const verdictIcon = document.getElementById("verdict-icon");
  const verdictTitle = document.getElementById("verdict-title");
  const verdictSummary = document.getElementById("verdict-summary");
  const riskScoreText = document.getElementById("risk-score-text");
  const detectedLangsText = document.getElementById("detected-langs-text");
  const analysisModeText = document.getElementById("analysis-mode-text");
  const useAiCheckbox = document.getElementById("use-ai-checkbox");
  const aiProviderPill = document.getElementById("ai-provider-pill");
  const aiInsightBox = document.getElementById("ai-insight-box");
  const aiIntentBadge = document.getElementById("ai-intent-badge");
  const aiInsightText = document.getElementById("ai-insight-text");
  const meterFill = document.getElementById("meter-fill");
  const reasonsList = document.getElementById("reasons-list");
  const nextStepsList = document.getElementById("next-steps-list");
  const highlightedBox = document.getElementById("highlighted-box");
  const extractedTextBox = document.getElementById("extracted-text-box");
  const extractedTextContent = document.getElementById("extracted-text-content");
  const highlightedMessage = document.getElementById("highlighted-message");
  const highlightExplanationsWrap = document.getElementById("highlight-explanations-wrap");
  const highlightExplanations = document.getElementById("highlight-explanations");
  const speakVerdictBtn = document.getElementById("speak-verdict-btn");

  const historySection = document.getElementById("history-section");
  const historyList = document.getElementById("history-list");
  const clearHistoryBtn = document.getElementById("clear-history-btn");

  function t(key) {
    return (UI_STRINGS[state.lang] && UI_STRINGS[state.lang][key]) || UI_STRINGS.en[key] || key;
  }

  function showNotice(text) {
    if (!text) {
      statusBanner.hidden = true;
      statusBanner.textContent = "";
      return;
    }
    statusBanner.textContent = text;
    statusBanner.hidden = false;
  }

  function applyFontSize(size) {
    const valid = ["normal", "large", "xlarge"].includes(size) ? size : "large";
    state.fontSize = valid;
    localStorage.setItem("sc_font_size", valid);
    document.documentElement.classList.remove("font-normal", "font-large", "font-xlarge");
    document.documentElement.classList.add(`font-${valid}`);
    document.body.classList.remove("font-normal", "font-large", "font-xlarge");
    document.querySelectorAll(".size-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.size === valid);
    });
  }

  function applyLanguage(lang) {
    state.lang = UI_STRINGS[lang] ? lang : "en";
    localStorage.setItem("sc_lang", state.lang);
    document.documentElement.lang = state.lang === "kn" ? "kn" : "en";

    document.querySelectorAll("[data-lang]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.lang === state.lang);
    });

    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      if (key) {
        el.textContent = t(key);
      }
    });

    const brandTitleEl = document.getElementById("brand-title");
    if (brandTitleEl) {
      if (state.lang === "kn") {
        brandTitleEl.innerHTML =
          '<span class="brand-namma">ನಮ್ಮ</span> <span class="brand-shield-word">ಶೀಲ್ಡ್</span> <span class="brand-subword">(NammaShield)</span>';
      } else {
        brandTitleEl.innerHTML =
          '<span class="brand-namma">Namma</span><span class="brand-shield-word">Shield</span>';
      }
    }

    messageInput.placeholder = t("placeholder");
    updateSpeakButtonVisibility();
    renderSamples();
    if (state.lastResult) {
      renderResult(state.lastResult, state.lastMessage);
    }
    renderHistory();
  }

  function escapeHtml(str) {
    return str
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function escapeRegex(str) {
    return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  function highlightTerms(text, terms) {
    if (!terms || terms.length === 0) {
      return escapeHtml(text);
    }
    const sorted = [...new Set(terms.filter((x) => x && x.length > 1))].sort(
      (a, b) => b.length - a.length
    );
    if (sorted.length === 0) {
      return escapeHtml(text);
    }
    const pattern = new RegExp(`(${sorted.map(escapeRegex).join("|")})`, "gi");
    const parts = text.split(pattern);
    return parts
      .map((part) => {
        const isMatch = sorted.some((term) => term.toLowerCase() === part.toLowerCase());
        return isMatch
          ? `<mark class="risk-mark">${escapeHtml(part)}</mark>`
          : escapeHtml(part);
      })
      .join("");
  }

  function renderResult(data, originalMessage) {
    state.lastResult = data;
    state.lastMessage = originalMessage;

    resultSection.hidden = false;
    verdictBanner.classList.remove("safe", "caution", "danger");
    verdictBanner.classList.add(data.risk_level);

    document.body.classList.remove("theme-safe", "theme-caution", "theme-danger");
    if (["safe", "caution", "danger"].includes(data.risk_level)) {
      document.body.classList.add(`theme-${data.risk_level}`);
    }

    const iconMap = {
      safe: "✅",
      caution: "⚠️",
      danger: "🚨",
    };
    verdictIcon.textContent = iconMap[data.risk_level] || "🛡️";
    verdictTitle.textContent = data.verdict[state.lang] || data.verdict.en;
    verdictSummary.textContent = data.summary[state.lang] || data.summary.en;
    riskScoreText.textContent = `${data.risk_score} / 100`;
    detectedLangsText.textContent = (data.detected_languages || []).join(", ");
    if (analysisModeText) {
      analysisModeText.textContent =
        data.analysis_mode === "hybrid_ai"
          ? `✨ Rules + ${(data.ai_analysis && data.ai_analysis.provider) || "AI"}`
          : "🛡️ Local Rules";
    }
    if (aiInsightBox) {
      const ai = data.ai_analysis;
      if (ai && ai.reasoning) {
        aiInsightBox.hidden = false;
        aiIntentBadge.textContent = ai.intent || `${ai.provider} (${ai.ai_risk_score}/100)`;
        aiInsightText.textContent = ai.reasoning[state.lang] || ai.reasoning.en || "";
      } else {
        aiInsightBox.hidden = true;
      }
    }
    meterFill.style.width = `${Math.max(8, data.risk_score)}%`;
    refreshVoices();

    reasonsList.innerHTML = "";
    if (data.reasons && data.reasons.length > 0) {
      data.reasons.forEach((reason) => {
        const li = document.createElement("li");
        if (reason.severity === "safe") {
          li.className = "reason-safe";
        }
        li.textContent = reason[state.lang] || reason.en;
        reasonsList.appendChild(li);
      });
    } else {
      const li = document.createElement("li");
      li.className = "reason-safe";
      li.textContent = t("noRedFlags");
      reasonsList.appendChild(li);
    }

    nextStepsList.innerHTML = "";
    const steps = data.next_steps[state.lang] || data.next_steps.en || [];
    steps.forEach((step) => {
      const li = document.createElement("li");
      li.textContent = step;
      nextStepsList.appendChild(li);
    });

    if (extractedTextBox && extractedTextContent) {
      if (data.extracted_text) {
        extractedTextBox.hidden = false;
        extractedTextContent.textContent = data.extracted_text;
      } else {
        extractedTextBox.hidden = true;
        extractedTextContent.textContent = "";
      }
    }

    const displaySourceText = originalMessage || data.extracted_text || "";
    if (data.highlights && data.highlights.length > 0 && displaySourceText) {
      highlightedBox.hidden = false;
      highlightedMessage.innerHTML = highlightTerms(displaySourceText, data.highlights);

      const details = data.highlight_details || [];
      highlightExplanations.innerHTML = "";
      if (details.length > 0) {
        highlightExplanationsWrap.hidden = false;
        details.forEach((item) => {
          const li = document.createElement("li");
          li.className = "highlight-explain-item";

          const badge = document.createElement("span");
          badge.className = "highlight-term-badge";
          badge.textContent = item.term;

          const reasonText = document.createElement("span");
          reasonText.className = "highlight-term-reason";
          reasonText.textContent = item[state.lang] || item.en;

          li.appendChild(badge);
          li.appendChild(reasonText);
          highlightExplanations.appendChild(li);
        });
      } else {
        highlightExplanationsWrap.hidden = true;
      }
    } else {
      highlightedBox.hidden = true;
      highlightedMessage.textContent = "";
      highlightExplanationsWrap.hidden = true;
      highlightExplanations.innerHTML = "";
    }

    resultSection.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function saveHistory(message, result) {
    const entry = {
      message,
      risk_level: result.risk_level,
      risk_score: result.risk_score,
      verdict: result.verdict,
      ts: Date.now(),
    };
    const filtered = state.history.filter((item) => item.message !== message);
    state.history = [entry, ...filtered].slice(0, 5);
    localStorage.setItem("sc_history", JSON.stringify(state.history));
    renderHistory();
  }

  function renderHistory() {
    if (!state.history.length) {
      historySection.hidden = true;
      return;
    }
    historySection.hidden = false;
    historyList.innerHTML = "";
    state.history.forEach((item) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "history-item";

      const snippet = document.createElement("span");
      snippet.className = "history-snippet";
      snippet.textContent = item.message;

      const badge = document.createElement("span");
      badge.className = `history-badge ${item.risk_level}`;
      badge.textContent = `${item.risk_score}/100`;

      btn.appendChild(snippet);
      btn.appendChild(badge);
      btn.addEventListener("click", () => {
        messageInput.value = item.message;
        analyzeCurrentMessage();
      });
      historyList.appendChild(btn);
    });
  }

  function clearScreenshot() {
    state.screenshotBase64 = "";
    state.screenshotMime = "";
    state.screenshotName = "";
    if (screenshotPreviewBox) screenshotPreviewBox.hidden = true;
    if (screenshotPreviewImg) screenshotPreviewImg.src = "";
    if (screenshotMetaText) screenshotMetaText.textContent = "";
    if (screenshotInput) screenshotInput.value = "";
  }

  function compressImageIfNeeded(file) {
    return new Promise((resolve, reject) => {
      const allowed = ["image/png", "image/jpeg", "image/jpg", "image/webp", "image/gif"];
      if (!file || !allowed.includes((file.type || "").toLowerCase())) {
        reject(new Error(t("screenshotInvalidType")));
        return;
      }

      const reader = new FileReader();
      reader.onerror = () => reject(new Error(t("screenshotInvalidType")));
      reader.onload = () => {
        const dataUrl = String(reader.result || "");
        // Keep GIFs or small PNG/JPEG images untouched; resize large screenshots for speed
        if (file.type === "image/gif" || file.size <= 900 * 1024) {
          const commaIdx = dataUrl.indexOf(",");
          resolve({
            dataUrl,
            base64: commaIdx >= 0 ? dataUrl.slice(commaIdx + 1) : dataUrl,
            mime: file.type === "image/jpg" ? "image/jpeg" : file.type,
          });
          return;
        }

        const img = new Image();
        img.onerror = () => {
          const commaIdx = dataUrl.indexOf(",");
          resolve({
            dataUrl,
            base64: commaIdx >= 0 ? dataUrl.slice(commaIdx + 1) : dataUrl,
            mime: file.type === "image/jpg" ? "image/jpeg" : file.type,
          });
        };
        img.onload = () => {
          const maxDim = 1400;
          let { width, height } = img;
          if (width > maxDim || height > maxDim) {
            const scale = Math.min(maxDim / width, maxDim / height);
            width = Math.round(width * scale);
            height = Math.round(height * scale);
          }
          const canvas = document.createElement("canvas");
          canvas.width = width;
          canvas.height = height;
          const ctx = canvas.getContext("2d");
          ctx.drawImage(img, 0, 0, width, height);
          const outMime = "image/jpeg";
          const outUrl = canvas.toDataURL(outMime, 0.88);
          const commaIdx = outUrl.indexOf(",");
          resolve({
            dataUrl: outUrl,
            base64: outUrl.slice(commaIdx + 1),
            mime: outMime,
          });
        };
        img.src = dataUrl;
      };
      reader.readAsDataURL(file);
    });
  }

  async function attachScreenshotFile(file) {
    showNotice("");
    try {
      const processed = await compressImageIfNeeded(file);
      state.screenshotBase64 = processed.base64;
      state.screenshotMime = processed.mime;
      state.screenshotName = file.name || "pasted-screenshot.png";
      if (screenshotPreviewImg) screenshotPreviewImg.src = processed.dataUrl;
      if (screenshotMetaText) {
        const kb = Math.max(1, Math.round((processed.base64.length * 0.75) / 1024));
        screenshotMetaText.textContent = `${state.screenshotName} (${kb} KB)`;
      }
      if (screenshotPreviewBox) screenshotPreviewBox.hidden = false;
      showNotice(t("screenshotPastedOk"));
    } catch (err) {
      showNotice((err && err.message) || t("screenshotInvalidType"));
    }
  }

  async function analyzeCurrentMessage() {
    const text = messageInput.value.trim();
    const hasScreenshot = Boolean(state.screenshotBase64);
    showNotice("");
    stopSpeaking();

    if (!text && !hasScreenshot) {
      showNotice(t("emptyMessageError"));
      messageInput.focus();
      return;
    }

    const checkSpan = analyzeBtn.querySelector("[data-i18n]");
    analyzeBtn.disabled = true;
    if (checkSpan) checkSpan.textContent = t("checkingBtn");

    try {
      const useAi = useAiCheckbox ? useAiCheckbox.checked : true;
      const requestBody = { message: text, ui_lang: state.lang, use_ai: useAi };
      if (hasScreenshot) {
        requestBody.image_base64 = state.screenshotBase64;
        requestBody.image_mime_type = state.screenshotMime;
      }
      const resp = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(requestBody),
      });
      const data = await resp.json();
      if (!resp.ok) {
        showNotice(data.error || t("serverError"));
        return;
      }
      const displayMsg = data.extracted_text
        ? (text ? `${text}\n\n${data.extracted_text}` : data.extracted_text)
        : text;
      renderResult(data, displayMsg);
      if (displayMsg) {
        saveHistory(displayMsg, data);
      }
    } catch (_err) {
      showNotice(t("serverError"));
    } finally {
      analyzeBtn.disabled = false;
      if (checkSpan) checkSpan.textContent = t("checkBtn");
    }
  }

  function renderSamples() {
    samplesList.innerHTML = "";
    state.samples.forEach((sample) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "sample-chip";
      const labelKey =
        state.lang === "kn" ? "label_kn" : state.lang === "kanglish" ? "label_kanglish" : "label_en";
      btn.textContent = sample[labelKey] || sample.label_en;
      btn.addEventListener("click", () => {
        messageInput.value = sample.text;
        analyzeCurrentMessage();
      });
      samplesList.appendChild(btn);
    });
  }

  async function loadSamples() {
    try {
      const resp = await fetch("/api/samples");
      if (!resp.ok) return;
      const data = await resp.json();
      state.samples = data.samples || [];
      renderSamples();
    } catch (_err) {
      // Ignore quietly if offline
    }
  }

  // Read Aloud (Text-to-Speech) with Kannada & Indian English voice prioritization
  function refreshVoices() {
    if (!("speechSynthesis" in window)) return [];
    state.voices = window.speechSynthesis.getVoices() || [];
    updateSpeakButtonVisibility();
    return state.voices;
  }

  function findKannadaVoice(voices, localOnly = false) {
    const list = voices && voices.length ? voices : refreshVoices();
    const isKn = (v) =>
      (v.lang.toLowerCase().startsWith("kn") ||
        v.name.toLowerCase().includes("kannada")) &&
      (!localOnly || v.localService);
    return (
      list.find((v) => isKn(v) && v.localService) ||
      list.find((v) => isKn(v) && /natural|online|google/i.test(v.name)) ||
      list.find(isKn) ||
      null
    );
  }

  function findIndianEnglishVoice(voices, localOnly = false) {
    const list = voices && voices.length ? voices : refreshVoices();
    const matchesFilter = (v) => !localOnly || v.localService;
    const isEnIn = (v) => {
      if (!matchesFilter(v)) return false;
      const lang = v.lang.toLowerCase().replace("_", "-");
      const name = v.name.toLowerCase();
      return (
        lang === "en-in" ||
        name.includes("india") ||
        /\b(neerja|prabhat|heera|ravi|veena|rishi|aditi|raveena)\b/i.test(name)
      );
    };
    return (
      list.find((v) => isEnIn(v) && v.localService) ||
      list.find((v) => isEnIn(v) && /natural|online|google/i.test(v.name)) ||
      list.find(isEnIn) ||
      list.find((v) => matchesFilter(v) && v.lang.toLowerCase().replace("_", "-").startsWith("en-gb")) ||
      list.find((v) => matchesFilter(v) && v.lang.toLowerCase().startsWith("en")) ||
      null
    );
  }

  function updateSpeakButtonVisibility() {
    if (!speakVerdictBtn) return;
    speakVerdictBtn.hidden = !("speechSynthesis" in window);
  }

  function clearSpeechWatchdog() {
    if (state.speechWatchdog) {
      clearTimeout(state.speechWatchdog);
      state.speechWatchdog = null;
    }
  }

  function stopSpeaking() {
    clearSpeechWatchdog();
    if ("speechSynthesis" in window) {
      window.speechSynthesis.cancel();
    }
    state.speaking = false;
    state.currentUtterance = null;
    const span = speakVerdictBtn.querySelector("[data-i18n]");
    if (span) span.textContent = t("listenBtn");
  }

  function speakWithFallback(attempts) {
    if (!attempts.length) {
      stopSpeaking();
      return;
    }

    const [current, ...rest] = attempts;
    const utterance = new SpeechSynthesisUtterance(current.text);
    utterance.rate = current.rate;
    utterance.pitch = 1.0;
    utterance.lang = current.lang;
    if (current.voice) {
      utterance.voice = current.voice;
    }

    let started = false;
    clearSpeechWatchdog();

    const triggerFallback = () => {
      clearSpeechWatchdog();
      if (!state.speaking || state.currentUtterance !== utterance) return;
      if (rest.length > 0) {
        window.speechSynthesis.cancel();
        speakWithFallback(rest);
      } else {
        stopSpeaking();
      }
    };

    utterance.onstart = () => {
      started = true;
      clearSpeechWatchdog();
    };
    utterance.onend = () => {
      if (state.currentUtterance === utterance) {
        stopSpeaking();
      }
    };
    utterance.onerror = () => {
      if (!started && rest.length > 0) {
        triggerFallback();
      } else if (state.currentUtterance === utterance) {
        stopSpeaking();
      }
    };

    state.currentUtterance = utterance;
    // Only cancel if already speaking/pending to preserve synchronous user-gesture audio playback
    if (window.speechSynthesis.speaking || window.speechSynthesis.pending) {
      window.speechSynthesis.cancel();
    }
    window.speechSynthesis.speak(utterance);

    // Watchdog: if cloud/regional TTS stays silent (no onstart within 1.1s), fall back automatically
    if (rest.length > 0) {
      state.speechWatchdog = setTimeout(() => {
        if (!started) {
          triggerFallback();
        }
      }, 1100);
    }
  }

  function speakVerdict() {
    if (!("speechSynthesis" in window) || !state.lastResult) return;

    if (state.speaking) {
      stopSpeaking();
      return;
    }

    const voices = refreshVoices();
    const r = state.lastResult;
    const clean = (txt) => (txt || "").replace(/—/g, ", ");

    const knText = `${clean(r.verdict.kn)}. ${clean(r.summary.kn)}`;
    const kgText = `${clean(r.verdict.kanglish)}. ${clean(r.summary.kanglish)}`;
    const enText = `${clean(r.verdict.en)}. ${clean(r.summary.en)}`;

    const knVoice = findKannadaVoice(voices);
    const inVoice = findIndianEnglishVoice(voices);
    const localInOrEnVoice = findIndianEnglishVoice(voices, true);

    const attempts = [];
    if (state.lang === "kn") {
      if (knVoice) {
        attempts.push({ text: knText, lang: knVoice.lang || "kn-IN", voice: knVoice, rate: 0.9 });
      }
      // Fallback if browser Kannada TTS fails or stays silent: speak Kanglish in Indian tone
      attempts.push({
        text: kgText,
        lang: (inVoice && inVoice.lang) || "en-IN",
        voice: inVoice,
        rate: 0.88,
      });
      if (localInOrEnVoice && localInOrEnVoice !== inVoice) {
        attempts.push({
          text: kgText,
          lang: localInOrEnVoice.lang || "en-IN",
          voice: localInOrEnVoice,
          rate: 0.88,
        });
      }
    } else {
      const targetText = state.lang === "kanglish" ? kgText : enText;
      attempts.push({
        text: targetText,
        lang: (inVoice && inVoice.lang) || "en-IN",
        voice: inVoice,
        rate: 0.88,
      });
      if (localInOrEnVoice && localInOrEnVoice !== inVoice) {
        attempts.push({
          text: targetText,
          lang: localInOrEnVoice.lang || "en-IN",
          voice: localInOrEnVoice,
          rate: 0.88,
        });
      }
    }

    state.speaking = true;
    const span = speakVerdictBtn.querySelector("[data-i18n]");
    if (span) span.textContent = t("stopListenBtn");

    speakWithFallback(attempts);
  }

  // Voice Dictation (where supported)
  function setupVoiceInput() {
    const SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;
    if (!SpeechRec) return;
    voiceBtn.hidden = false;

    voiceBtn.addEventListener("click", () => {
      const rec = new SpeechRec();
      rec.lang = state.lang === "kn" ? "kn-IN" : "en-IN";
      rec.interimResults = false;
      rec.maxAlternatives = 1;

      const label = voiceBtn.querySelector("[data-i18n]");
      if (label) label.textContent = t("voiceListening");
      voiceBtn.disabled = true;

      rec.onresult = (event) => {
        const transcript = event.results[0][0].transcript;
        messageInput.value = messageInput.value
          ? `${messageInput.value.trim()} ${transcript}`
          : transcript;
      };
      rec.onerror = () => {};
      rec.onend = () => {
        voiceBtn.disabled = false;
        if (label) label.textContent = t("voiceBtn");
      };
      rec.start();
    });
  }

  // Event Listeners
  document.querySelectorAll("[data-lang]").forEach((btn) => {
    btn.addEventListener("click", () => applyLanguage(btn.dataset.lang));
  });

  document.querySelectorAll(".size-btn").forEach((btn) => {
    btn.addEventListener("click", () => applyFontSize(btn.dataset.size));
  });

  pasteBtn.addEventListener("click", async () => {
    showNotice("");
    try {
      if (!navigator.clipboard || !navigator.clipboard.readText) {
        showNotice(t("pasteFailedError"));
        return;
      }
      const clipText = await navigator.clipboard.readText();
      if (!clipText.trim()) {
        showNotice(t("pasteFailedError"));
        return;
      }
      messageInput.value = clipText;
      showNotice(t("pastedOk"));
    } catch (_err) {
      showNotice(t("pasteFailedError"));
    }
  });

  clearBtn.addEventListener("click", () => {
    messageInput.value = "";
    clearScreenshot();
    showNotice("");
    stopSpeaking();
    resultSection.hidden = true;
    document.body.classList.remove("theme-safe", "theme-caution", "theme-danger");
    state.lastResult = null;
    messageInput.focus();
  });

  if (uploadShotBtn && screenshotInput) {
    uploadShotBtn.addEventListener("click", () => screenshotInput.click());
    screenshotInput.addEventListener("change", () => {
      if (screenshotInput.files && screenshotInput.files[0]) {
        attachScreenshotFile(screenshotInput.files[0]);
      }
    });
  }

  if (removeShotBtn) {
    removeShotBtn.addEventListener("click", () => {
      clearScreenshot();
      showNotice("");
    });
  }

  if (pasteShotBtn) {
    pasteShotBtn.addEventListener("click", async () => {
      showNotice("");
      try {
        if (navigator.clipboard && navigator.clipboard.read) {
          const items = await navigator.clipboard.read();
          for (const item of items) {
            const imgType = item.types.find((tp) => tp.startsWith("image/"));
            if (imgType) {
              const blob = await item.getType(imgType);
              const ext = imgType.split("/")[1] || "png";
              const file = new File([blob], `clipboard-screenshot.${ext}`, { type: imgType });
              await attachScreenshotFile(file);
              return;
            }
          }
        }
        showNotice(t("screenshotPasteGuide"));
      } catch (_err) {
        showNotice(t("screenshotPasteGuide"));
      }
    });
  }

  // Allow Ctrl+V image pasting anywhere on the page
  document.addEventListener("paste", (event) => {
    const items = event.clipboardData && event.clipboardData.items;
    if (!items) return;
    for (const item of items) {
      if (item.type && item.type.startsWith("image/")) {
        const file = item.getAsFile();
        if (file) {
          event.preventDefault();
          attachScreenshotFile(file);
          return;
        }
      }
    }
  });

  // Allow dragging and dropping a screenshot onto the input card
  if (inputCard) {
    inputCard.addEventListener("dragover", (event) => {
      event.preventDefault();
      inputCard.classList.add("drag-over");
    });
    inputCard.addEventListener("dragleave", () => {
      inputCard.classList.remove("drag-over");
    });
    inputCard.addEventListener("drop", (event) => {
      event.preventDefault();
      inputCard.classList.remove("drag-over");
      const files = event.dataTransfer && event.dataTransfer.files;
      if (files && files[0]) {
        attachScreenshotFile(files[0]);
      }
    });
  }

  analyzeBtn.addEventListener("click", analyzeCurrentMessage);
  speakVerdictBtn.addEventListener("click", speakVerdict);

  clearHistoryBtn.addEventListener("click", () => {
    state.history = [];
    localStorage.removeItem("sc_history");
    renderHistory();
  });

  async function loadHealthStatus() {
    if (!aiProviderPill) return;
    try {
      const resp = await fetch("/api/health");
      if (!resp.ok) return;
      const data = await resp.json();
      if (data.ai_enrichment_enabled && data.ai_provider) {
        aiProviderPill.textContent = `✨ ${data.ai_provider} AI Connected`;
        aiProviderPill.classList.add("active");
      } else {
        aiProviderPill.textContent = "🛡️ Offline Rules Only (No AI Key Set)";
        aiProviderPill.classList.remove("active");
      }
    } catch (_err) {
      // Ignore quietly
    }
  }

  // Init
  if ("speechSynthesis" in window) {
    refreshVoices();
    window.speechSynthesis.onvoiceschanged = refreshVoices;
  }
  applyFontSize(state.fontSize);
  applyLanguage(state.lang);
  setupVoiceInput();
  loadHealthStatus();
  loadSamples();
})();
