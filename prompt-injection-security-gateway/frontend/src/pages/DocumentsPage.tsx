import React, { useEffect, useState } from "react";
import { FileText, UploadCloud } from "lucide-react";
import { apiRequest } from "../services/api";
import { DecisionBadge } from "../components/Badges";

export default function DocumentsPage() {
  const [docs, setDocs] = useState<any[]>([]);
  const [formats, setFormats] = useState<string[]>([]);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState("");
  const [activeDoc, setActiveDoc] = useState<any>(null);

  async function load() {
    const [d, fm] = await Promise.all([apiRequest("/documents"), apiRequest("/documents/supported-formats")]);
    setDocs(d || []);
    setFormats(fm.extensions || []);
  }

  useEffect(() => { load().catch((e) => setError(e.message)); }, []);

  async function handleFiles(fileList: FileList | null) {
    if (!fileList || fileList.length === 0) return;
    setUploading(true);
    setError("");
    try {
      const fd = new FormData();
      if (fileList.length === 1) {
        fd.append("file", fileList[0]);
        await apiRequest("/documents/scan", { method: "POST", body: fd });
      } else {
        Array.from(fileList).forEach((f) => fd.append("files", f));
        await apiRequest("/documents/scan/batch", { method: "POST", body: fd });
      }
      await load();
    } catch (e: any) {
      setError(e.message);
    } finally {
      setUploading(false);
    }
  }

  async function openReport(id: string) {
    const det = await apiRequest(`/documents/${id}`);
    setActiveDoc(det);
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Multi-Format Document Security Scanner</h1>
        <p className="text-sm text-slate-400">Passively extracts text across documents, emails, and images (OCR when installed) and scans through all 4 layers.</p>
      </div>

      <label
        onDragOver={(e) => e.preventDefault()}
        onDrop={(e) => { e.preventDefault(); handleFiles(e.dataTransfer.files); }}
        className="block border-2 border-dashed border-slate-700 hover:border-blue-500 rounded-2xl bg-[#111E30] p-10 text-center cursor-pointer transition"
      >
        <input type="file" multiple className="hidden" onChange={(e) => handleFiles(e.target.files)} />
        <UploadCloud className="w-10 h-10 text-cyan-400 mx-auto mb-3" />
        <div className="font-semibold">{uploading ? "Scanning document(s)..." : "Drag & drop files here, or click to browse"}</div>
        <div className="text-xs text-slate-400 mt-2">Max 16 MB per file • Supported: {formats.join(", ")}</div>
      </label>

      {error && <div className="p-3 bg-red-500/10 border border-red-500/30 rounded-lg text-xs text-red-300">{error}</div>}

      <div className="bg-[#111E30] border border-slate-800 rounded-xl overflow-x-auto">
        <table className="w-full text-xs">
          <thead>
            <tr className="text-left text-slate-400 border-b border-slate-800 bg-[#0B1424]/50">
              <th className="p-3">Filename</th>
              <th className="p-3">Type</th>
              <th className="p-3">Extraction</th>
              <th className="p-3">Scan Status</th>
              <th className="p-3">Risk</th>
              <th className="p-3">Decision</th>
              <th className="p-3">Report</th>
            </tr>
          </thead>
          <tbody>
            {docs.length === 0 && <tr><td colSpan={7} className="p-8 text-center text-slate-500">No documents scanned yet.</td></tr>}
            {docs.map((d) => (
              <tr key={d.document_id} className="border-b border-slate-800/50 hover:bg-slate-900/40">
                <td className="p-3 flex items-center gap-2"><FileText className="w-3.5 h-3.5 text-blue-400" />{d.original_filename}</td>
                <td className="p-3 font-mono">{d.extension}</td>
                <td className="p-3">{d.extraction_status}</td>
                <td className="p-3">{d.scan_status}</td>
                <td className="p-3 font-semibold">{d.risk_score}</td>
                <td className="p-3"><DecisionBadge decision={d.policy_decision} /></td>
                <td className="p-3"><button onClick={() => openReport(d.document_id)} className="text-cyan-400 hover:underline">View</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {activeDoc && (
        <div className="fixed inset-0 bg-black/70 flex items-center justify-center p-4 z-50" onClick={() => setActiveDoc(null)}>
          <div className="bg-[#111E30] border border-slate-700 rounded-xl max-w-2xl w-full max-h-[85vh] overflow-y-auto p-6 space-y-4" onClick={(e) => e.stopPropagation()}>
            <div className="flex justify-between items-center">
              <h3 className="font-bold">{activeDoc.original_filename}</h3>
              <button onClick={() => setActiveDoc(null)} className="text-slate-400 hover:text-white">Close</button>
            </div>
            <div className="flex gap-3 text-xs"><DecisionBadge decision={activeDoc.policy_decision} /><span>OCR: {activeDoc.ocr_status}</span><span>Hash: {activeDoc.file_hash?.slice(0, 16)}...</span></div>
            <p className="text-xs text-slate-300">{activeDoc.explanation}</p>
            <div className="bg-[#0B1424] p-3 rounded-lg text-xs max-h-48 overflow-y-auto whitespace-pre-wrap">{activeDoc.extracted_text || "(No text extracted)"}</div>
          </div>
        </div>
      )}
    </div>
  );
}
