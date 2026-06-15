const express = require('express');
const { exec } = require('child_process');
const fs = require('fs');
const PDFDocument = require('pdfkit');
const db = require('./db');

const app = express();
app.use(express.json());
app.use(express.static('public'));

const config = fs.existsSync('./config.js')
  ? require('./config.js')
  : { geminiApiKey: process.env.GEMINI_API_KEY };

app.post('/api/scan-network', (req, res) => {
  const { subnet } = req.body;

  if (!/^[0-9.\/]+$/.test(subnet)) {
    return res.status(400).json({ error: 'Sous-reseau invalide' });
  }

  exec(`nmap -sn ${subnet}`, { timeout: 120000 }, (err, stdout) => {
    if (err) return res.status(500).json({ error: err.message });

    const ips = [...stdout.matchAll(/Nmap scan report for (?:.*\()?([\d.]+)\)?/g)]
      .map(m => m[1]);

    res.json({ hosts: ips });
  });
});

app.post('/api/scan', (req, res) => {
  const { target } = req.body;

  if (!/^[a-zA-Z0-9.\-]+$/.test(target)) {
    return res.status(400).json({ error: 'Cible invalide' });
  }

  exec(`nmap -sV -T4 ${target}`, { timeout: 120000 }, (err, stdout, stderr) => {
    if (err && !stdout) return res.status(500).json({ error: stderr || err.message });
    res.json({ result: stdout, target });
  });
});

async function searchLegislation(country) {
  try {
    const response = await fetch('https://api.tavily.com/search', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        api_key: config.tavilyApiKey,
        query: `legislation cybersecurite protection donnees personnelles ${country} 2025 2026`,
        search_depth: 'basic',
        max_results: 4
      })
    });
    const data = await response.json();
    if (!data.results) return '';
    return data.results.map(r => `- ${r.title}: ${r.content.slice(0, 300)}`).join('\n');
  } catch (e) {
    console.error('Erreur Tavily:', e.message);
    return '';
  }
}

app.post('/api/analyze', async (req, res) => {
  const { scanResult, target, country } = req.body;
  const pays = country || 'International';

  console.log(`Recherche legislation pour: ${pays}`);
  const legislationContext = await searchLegislation(pays);

  const prompt = `Tu es un expert en cybersecurite specialise en conformite internationale (ISO 27001, NIST CSF, CIS Controls) et en reglementation locale.

Voici les resultats bruts d'un scan Nmap pour la cible ${target}, situee en ${pays} :

${scanResult}

Contexte reglementaire actuel pour ${pays} (issu de recherches recentes) :
${legislationContext || 'Aucune information specifique trouvee - base-toi uniquement sur les frameworks internationaux.'}

Reponds en JSON STRICT avec cette structure exacte (rien d'autre avant/apres) :
{
  "risk_score": <nombre entier de 0 a 10, 10 = tres risque>,
  "summary": "<resume en 2 phrases>",
  "findings": [
    {"level": "CRITIQUE|ELEVE|MOYEN|FAIBLE", "title": "...", "explanation": "...", "framework_ref": "<framework international ET si pertinent reference locale du contexte fourni>", "recommendation": "..."}
  ],
  "action_plan": ["<action 1>", "<action 2>", "..."],
  "legislation_note": "<1-2 phrases resumant le cadre legal applicable en ${pays}, base sur le contexte fourni>"
}`;

  try {
    const response = await fetch('https://api.groq.com/openai/v1/chat/completions', {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${config.groqApiKey}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        model: 'llama-3.3-70b-versatile',
        messages: [
          { role: 'system', content: 'Tu reponds uniquement en JSON valide, sans texte avant ou apres.' },
          { role: 'user', content: prompt }
        ],
        temperature: 0.2,
        response_format: { type: "json_object" }
      })
    });

    const data = await response.json();
    console.log('=== REPONSE GROQ ===');
    console.log(JSON.stringify(data, null, 2));
    if (!data.choices || !data.choices[0]) {
      return res.status(500).json({ error: 'Reponse Groq invalide: ' + JSON.stringify(data) });
    }
    const rawText = data.choices[0].message.content;
    const analysis = JSON.parse(rawText);

    const previous = db.getLastScan(target);

    const saved = db.saveScan({
      target,
      scanRaw: scanResult,
      analysis: JSON.stringify(analysis),
      riskScore: analysis.risk_score
    });

    res.json({
      analysis,
      id: saved.lastInsertRowid,
      previousScore: previous ? previous.risk_score : null,
      previousDate: previous ? previous.created_at : null
    });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get('/api/history/:target', (req, res) => {
  res.json(db.getHistory(req.params.target));
});

app.get('/api/dashboard', (req, res) => {
  res.json(db.getAllLatest());
});

app.get('/api/report/:id/pdf', (req, res) => {
  const scan = db.getScanById(req.params.id);
  if (!scan) return res.status(404).send('Scan introuvable');

  const analysis = JSON.parse(scan.analysis);
  const doc = new PDFDocument({ margin: 50 });

  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Disposition', `attachment; filename="rapport_${scan.target}_${scan.id}.pdf"`);
  doc.pipe(res);

  doc.fontSize(20).text('Rapport d\'Audit de Securite', { align: 'center' });
  doc.fontSize(10).fillColor('gray').text(`CyberAudit - ${new Date(scan.created_at).toLocaleString('fr-FR')}`, { align: 'center' });
  doc.moveDown(2);

  doc.fillColor('black').fontSize(14).text(`Cible : ${scan.target}`);
  doc.fontSize(14).text(`Score de risque : ${analysis.risk_score}/10`);
  doc.moveDown();
  doc.fontSize(12).text('Resume :', { underline: true });
  doc.fontSize(11).text(analysis.summary);
  doc.moveDown();

  doc.fontSize(12).text('Constats :', { underline: true });
  analysis.findings.forEach((f) => {
    doc.moveDown(0.5);
    doc.fontSize(11).fillColor('red').text(`[${f.level}] ${f.title}`);
    doc.fillColor('black').fontSize(10).text(`Explication : ${f.explanation}`);
    doc.text(`Reference : ${f.framework_ref}`);
    doc.text(`Recommandation : ${f.recommendation}`);
  });

  doc.moveDown();
  doc.fontSize(12).text('Plan d\'action :', { underline: true });
  analysis.action_plan.forEach((a, i) => {
    doc.fontSize(10).text(`${i + 1}. ${a}`);
  });

  doc.end();
});

const PORT = 3000;
app.listen(PORT, () => console.log(`CyberAudit running on http://localhost:${PORT}`));
