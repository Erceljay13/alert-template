import { useState } from "react";

interface AlertData {
  xdr_event?: {
    display_name?: string;
    description?: string;
    tactic?: { name?: string };
    technique?: { name?: string };
    xdr_killchain_stage?: string;
  };
  srcip?: string;
  srcip_reputation?: string;
  srcip_geo?: { countryName?: string };
  tenant_name?: string;
  engid_name?: string;
  event_score?: number;
  event_status?: string;
  state?: string;
  timestamp_utc?: string;
  orig_timestamp_utc?: string;
  event_name?: string;
}

interface VTResult {
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
}

function generateMessage(data: AlertData): string {
  const displayName = data?.xdr_event?.display_name || "Unknown Alert";
  const description = data?.xdr_event?.description || "";

  const firstLetter = displayName.trim()[0].toLowerCase();
  const vowels = ["a", "e", "i", "o", "u"];
  const opener = vowels.includes(firstLetter)
    ? `We've received an alert regarding an ${displayName}.`
    : `We've received an alert about a ${displayName}.`;

  return `${opener}\n${description}`;
}

const styles: { [key: string]: React.CSSProperties } = {
  wrap: {
    background: "#0a0e17",
    borderRadius: 12,
    padding: 24,
    fontFamily: "'Courier New', monospace",
    border: "1px solid #1a2a3a",
    maxWidth: 700,
    margin: "2rem auto",
  },
  title: {
    color: "#00e5ff",
    fontSize: 13,
    letterSpacing: 3,
    textTransform: "uppercase",
    margin: "0 0 20px",
    fontWeight: 500,
  },
  label: {
    color: "#4a7a9b",
    fontSize: 11,
    letterSpacing: 2,
    textTransform: "uppercase",
    marginBottom: 6,
    display: "block",
  },
  textarea: {
    width: "100%",
    background: "#060a12",
    border: "1px solid #1a3a4a",
    color: "#7ecfef",
    fontFamily: "'Courier New', monospace",
    fontSize: 12,
    padding: 12,
    borderRadius: 6,
    resize: "vertical",
    boxSizing: "border-box",
    outline: "none",
  },
  select: {
    width: "100%",
    background: "#060a12",
    border: "1px solid #1a3a4a",
    color: "#7ecfef",
    fontFamily: "'Courier New', monospace",
    fontSize: 12,
    padding: 10,
    borderRadius: 6,
    boxSizing: "border-box",
    outline: "none",
    marginBottom: 8,
    cursor: "pointer",
  },
  btn: {
    background: "transparent",
    border: "1px solid #00e5ff",
    color: "#00e5ff",
    fontFamily: "'Courier New', monospace",
    fontSize: 12,
    letterSpacing: 2,
    textTransform: "uppercase",
    padding: "10px 24px",
    borderRadius: 4,
    cursor: "pointer",
    marginTop: 12,
  },
  copyBtn: {
    background: "transparent",
    border: "1px solid #00ff9d",
    color: "#00ff9d",
    fontFamily: "'Courier New', monospace",
    fontSize: 12,
    letterSpacing: 2,
    textTransform: "uppercase",
    padding: "10px 24px",
    borderRadius: 4,
    cursor: "pointer",
    marginTop: 10,
  },
  clearBtn: {
    background: "transparent",
    border: "1px solid #ff4757",
    color: "#ff4757",
    fontFamily: "'Courier New', monospace",
    fontSize: 12,
    letterSpacing: 2,
    textTransform: "uppercase",
    padding: "10px 24px",
    borderRadius: 4,
    cursor: "pointer",
    marginTop: 12,
  },
  output: {
    width: "100%",
    background: "#060a12",
    border: "1px solid #1a3a4a",
    borderLeft: "3px solid #00e5ff",
    borderRadius: 6,
    padding: 14,
    color: "#c8e6f5",
    fontSize: 13,
    lineHeight: 1.8,
    boxSizing: "border-box",
    resize: "vertical",
    outline: "none",
    fontFamily: "'Courier New', monospace",
  },
  error: { color: "#ff4757", fontSize: 12, marginTop: 8, letterSpacing: 1 },
  tag: {
    display: "inline-block",
    background: "#00e5ff22",
    color: "#00e5ff",
    fontSize: 10,
    letterSpacing: 2,
    padding: "3px 10px",
    borderRadius: 3,
    border: "1px solid #00e5ff44",
    marginBottom: 16,
  },
  divider: { border: "none", borderTop: "1px solid #1a2a3a", margin: "20px 0" },
};

export default function AlertTemplateGenerator() {
  const [jsonInput, setJsonInput] = useState("");
  const [output, setOutput] = useState("");
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);
  const [vtResult, setVtResult] = useState<VTResult | null>(null);
  const [vtLoading, setVtLoading] = useState(false);
  const [vtError, setVtError] = useState("");
  const [srcip, setSrcip] = useState("");

  const checkVirusTotal = async (ip: string) => {
    setVtLoading(true);
    setVtError("");
    setVtResult(null);
    try {
      const response = await fetch(`http://localhost:5000/api/vt/${ip}`, {
        headers: {
          "x-apikey": process.env.REACT_APP_VT_API_KEY || "",
        },
      });
      if (!response.ok) throw new Error("VirusTotal API error");
      const data = await response.json();
      const stats = data?.data?.attributes?.last_analysis_stats;
      setVtResult({
        malicious: stats?.malicious || 0,
        suspicious: stats?.suspicious || 0,
        harmless: stats?.harmless || 0,
        undetected: stats?.undetected || 0,
      });
    } catch {
      setVtError("// ERROR: Could not fetch VirusTotal data");
    } finally {
      setVtLoading(false);
    }
  };

  const handleGenerate = () => {
    setError("");
    setOutput("");
    setVtResult(null);
    setVtError("");
    if (!jsonInput.trim()) {
      setError("// ERROR: No JSON input detected");
      return;
    }
    try {
      const data: AlertData = JSON.parse(jsonInput);
      setOutput(generateMessage(data));
      if (data.srcip) {
        setSrcip(data.srcip);
        checkVirusTotal(data.srcip);
      }
    } catch {
      setError("// ERROR: Invalid JSON — check syntax and retry");
    }
  };

  const handleClear = () => {
    setJsonInput("");
    setOutput("");
    setError("");
    setCopied(false);
    setVtResult(null);
    setVtError("");
    setSrcip("");
  };

  const handleCopy = () => {
    navigator.clipboard.writeText(output);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const getVtVerdict = () => {
    if (!vtResult) return null;
    if (vtResult.malicious > 0)
      return {
        label: "Malicious",
        color: "#ff4757",
        bg: "#2a0010",
        border: "#993556",
      };
    if (vtResult.suspicious > 0)
      return {
        label: "Suspicious",
        color: "#EF9F27",
        bg: "#2a1f00",
        border: "#BA7517",
      };
    return {
      label: "Clean",
      color: "#00ff9d",
      bg: "#002a1a",
      border: "#0F6E56",
    };
  };

  const verdict = getVtVerdict();

  return (
    <div style={styles.wrap}>
      <p style={styles.title}>Alert Template Generator</p>
      <span style={styles.tag}>SOC Automation Tool</span>

      <label style={styles.label}>Input — Alert JSON</label>
      <textarea
        style={styles.textarea}
        rows={10}
        value={jsonInput}
        onChange={(e) => setJsonInput(e.target.value)}
        placeholder="// Paste alert JSON here..."
      />

      <br />
      <div style={{ display: "flex", gap: 12 }}>
        <button style={styles.btn} onClick={handleGenerate}>
          [ Generate Template ]
        </button>
        <button style={styles.clearBtn} onClick={handleClear}>
          [ Clear All ]
        </button>
      </div>

      {error && <p style={styles.error}>{error}</p>}

      {output && (
        <>
          <hr style={styles.divider} />
          <div
            style={{
              background: "#060a12",
              border: "1px solid #1a3a4a",
              borderLeft: "3px solid #00e5ff",
              borderRadius: 6,
              padding: "12px 16px",
              marginBottom: 16,
              display: "flex",
              alignItems: "center",
              gap: 12,
            }}
          >
            <span
              style={{
                color: "#4a7a9b",
                fontSize: 11,
                letterSpacing: 2,
                textTransform: "uppercase",
              }}
            >
              Send to:
            </span>
            <span
              style={{
                color: "#00e5ff",
                fontSize: 16,
                fontWeight: 500,
                fontFamily: "'Courier New', monospace",
              }}
            >
              {JSON.parse(jsonInput)?.tenant_name || "Unknown Tenant"}
            </span>
          </div>

          {(() => {
            const parsed = JSON.parse(jsonInput);
            if (parsed?.tenant_name === "MWELL" && parsed?.action === "deny") {
              return (
                <div
                  style={{
                    background: "#2a1f00",
                    border: "1px solid #BA7517",
                    borderLeft: "3px solid #EF9F27",
                    borderRadius: 6,
                    padding: "12px 16px",
                    marginBottom: 16,
                    display: "flex",
                    alignItems: "center",
                    gap: 10,
                  }}
                >
                  <span style={{ fontSize: 16 }}>⚠</span>
                  <span
                    style={{
                      color: "#EF9F27",
                      fontSize: 13,
                      fontFamily: "'Courier New', monospace",
                      letterSpacing: 1,
                    }}
                  >
                    WARNING: No need to send — action is DENY for MWELL
                  </span>
                </div>
              );
            }
            return null;
          })()}

          <label style={styles.label}>Output — Generated Message</label>
          <textarea
            style={styles.output}
            rows={7}
            value={output}
            onChange={(e) => setOutput(e.target.value)}
          />
          <br />
          <button style={styles.copyBtn} onClick={handleCopy}>
            {copied ? "// Copied!" : "[ Copy Message ]"}
          </button>

          <hr style={styles.divider} />
          <label style={styles.label}>VirusTotal — IP Check: {srcip}</label>

          {vtLoading && (
            <p style={{ color: "#4a7a9b", fontSize: 12, letterSpacing: 1 }}>
              // Scanning IP on VirusTotal...
            </p>
          )}

          {vtError && <p style={styles.error}>{vtError}</p>}

          {vtResult && verdict && (
            <div style={{ marginTop: 8 }}>
              <div
                style={{
                  display: "flex",
                  gap: 10,
                  flexWrap: "wrap",
                  marginBottom: 12,
                }}
              >
                <span
                  style={{
                    background: verdict.bg,
                    border: `1px solid ${verdict.border}`,
                    color: verdict.color,
                    fontFamily: "'Courier New', monospace",
                    fontSize: 12,
                    padding: "6px 14px",
                    borderRadius: 20,
                  }}
                >
                  ● Verdict: {verdict.label}
                </span>
                <span
                  style={{
                    background: "#2a0010",
                    border: "1px solid #993556",
                    color: "#ED93B1",
                    fontFamily: "'Courier New', monospace",
                    fontSize: 12,
                    padding: "6px 14px",
                    borderRadius: 20,
                  }}
                >
                  ✕ Malicious: {vtResult.malicious}
                </span>
                <span
                  style={{
                    background: "#2a1f00",
                    border: "1px solid #BA7517",
                    color: "#EF9F27",
                    fontFamily: "'Courier New', monospace",
                    fontSize: 12,
                    padding: "6px 14px",
                    borderRadius: 20,
                  }}
                >
                  ⚠ Suspicious: {vtResult.suspicious}
                </span>
                <span
                  style={{
                    background: "#002a1a",
                    border: "1px solid #0F6E56",
                    color: "#00ff9d",
                    fontFamily: "'Courier New', monospace",
                    fontSize: 12,
                    padding: "6px 14px",
                    borderRadius: 20,
                  }}
                >
                  ✓ Harmless: {vtResult.harmless}
                </span>
              </div>

              <hr style={styles.divider} />
              <label style={styles.label}>Aegis Case Status</label>
              <div
                style={{
                  display: "flex",
                  gap: 10,
                  flexWrap: "wrap",
                  marginTop: 8,
                }}
              >
                {(() => {
                  const parsed = JSON.parse(jsonInput);
                  const isMwellDeny =
                    parsed?.tenant_name === "MWELL" &&
                    parsed?.action === "deny";

                  if (isMwellDeny) {
                    return (
                      <>
                        <span
                          style={{
                            background: "#002a1a",
                            border: "1px solid #0F6E56",
                            color: "#00ff9d",
                            fontFamily: "'Courier New', monospace",
                            fontSize: 12,
                            padding: "6px 14px",
                            borderRadius: 20,
                          }}
                        >
                          ✓ Confirmed
                        </span>
                        <span
                          style={{
                            background: "#001a2a",
                            border: "1px solid #185FA5",
                            color: "#85B7EB",
                            fontFamily: "'Courier New', monospace",
                            fontSize: 12,
                            padding: "6px 14px",
                            borderRadius: 20,
                          }}
                        >
                          ✓ False Positive
                        </span>
                        <span
                          style={{
                            background: "#002a1a",
                            border: "1px solid #0F6E56",
                            color: "#00ff9d",
                            fontFamily: "'Courier New', monospace",
                            fontSize: 12,
                            padding: "6px 14px",
                            borderRadius: 20,
                          }}
                        >
                          ✓ Remediated
                        </span>
                      </>
                    );
                  }

                  return (
                    <>
                      <span
                        style={{
                          background: "#2a1f00",
                          border: "1px solid #BA7517",
                          color: "#EF9F27",
                          fontFamily: "'Courier New', monospace",
                          fontSize: 12,
                          padding: "6px 14px",
                          borderRadius: 20,
                        }}
                      >
                        ⚠ Waiting for status
                      </span>
                      <span
                        style={{
                          background:
                            vtResult.malicious > 0 ? "#2a0010" : "#001a2a",
                          border:
                            vtResult.malicious > 0
                              ? "1px solid #993556"
                              : "1px solid #185FA5",
                          color: vtResult.malicious > 0 ? "#ED93B1" : "#85B7EB",
                          fontFamily: "'Courier New', monospace",
                          fontSize: 12,
                          padding: "6px 14px",
                          borderRadius: 20,
                        }}
                      >
                        {vtResult.malicious > 0
                          ? "✕ True Positive"
                          : "✓ To Be Confirmed"}
                      </span>
                      <span
                        style={{
                          background: "#2a0010",
                          border: "1px solid #993556",
                          color: "#ED93B1",
                          fontFamily: "'Courier New', monospace",
                          fontSize: 12,
                          padding: "6px 14px",
                          borderRadius: 20,
                        }}
                      >
                        ✕ Not Remediated
                      </span>
                    </>
                  );
                })()}
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
