// The ten queries of the demo, in the order it runs them.
// Written by `python -m demo.demo --write-cypher`. Do not edit.

// 1. Thirteen public registries, each with its licence  (layer: real)
// First, what is this graph made of? (The synthetic enterprise is the fourteenth source.)
MATCH (s:Source) WHERE NOT s.id IN ['opensecops-twin', 'research-kit-linker']
RETURN s.name AS source, s.license AS licence
ORDER BY source;

// 2. Log4Shell in the public record  (layer: real)
// One bug: its severity, how likely it is to be exploited, and the weaknesses behind it.
MATCH (c:CVE {id: 'CVE-2021-44228'})-[:HAS_WEAKNESS]->(w:CWE)
RETURN c.id AS cve, c.cvss_v31_score AS cvss, c.epss_score AS epss,
       c.kev_date_added AS in_kev_since, w.id AS weakness, w.name AS weakness_name
ORDER BY weakness;

// 3. The vendors whose products it affects  (layer: real)
// NVD lists every product it affects, and who makes each one.
MATCH (:CVE {id: 'CVE-2021-44228'})-[:AFFECTS_PRODUCT]->(p:Product)-[:MADE_BY]->(v:Vendor)
RETURN v.name AS vendor, count(p) AS products
ORDER BY products DESC, vendor LIMIT 8;

// 4. What an attacker does with it  (layer: real)
// CTID's analysts map it to ATT&CK techniques, each with its role and tactic.
MATCH (:CVE {id: 'CVE-2021-44228'})-[m:MAPS_TO_TECHNIQUE]->(t:Technique)-[:IN_TACTIC]->(ta:Tactic)
WHERE m.source = 'ctid-mappings'
RETURN t.id AS technique, t.name AS name, m.mapping_types AS role, ta.name AS tactic
ORDER BY technique, tactic;

// 5. What counters the way in  (layer: real)
// The way in is Exploit Public-Facing Application (T1190): the D3FEND defences against it,
// and how many NIST SP 800-53 controls implement each.
MATCH (:Technique {id: 'T1190'})<-[:COUNTERS]-(d:DefensiveTechnique)
OPTIONAL MATCH (d)<-[:IMPLEMENTED_BY]-(sc:SecurityControl)
RETURN d.name AS d3fend_defence, count(sc) AS nist_controls
ORDER BY nist_controls DESC, d3fend_defence LIMIT 8;

// 6. What detects it  (layer: real)
// The Sigma rules written for this CVE.
MATCH (r:DetectionRule)-[:DETECTS_VULN]->(:CVE {id: 'CVE-2021-44228'})
RETURN r.title AS sigma_rule, r.level AS level
ORDER BY sigma_rule;

// 7. Where it runs in the enterprise  (layer: both)
// Now the synthetic enterprise: the installed components that carry it, and the systems that run them.
MATCH (:CVE {id: 'CVE-2021-44228'})<-[:ALIASES]-(:Advisory)<-[:VULNERABLE_TO]-(s:SBOMComponent)
      <-[:RUNS]-(a:Asset)-[:IN_ZONE]->(z:SecurityZone)
RETURN a.id AS asset, z.name AS zone, a.is_crown_jewel AS crown_jewel,
       s.name AS component, s.version AS version
ORDER BY asset;

// 8. The route from the internet to the crown jewel  (layer: synthetic)
// One of them is a crown-jewel database. Three network flows lead to it from the internet.
MATCH (i:Asset {id: 'internet'})-[:OPENS]->(f1:NetworkFlow)-[:REACHES]->(a1:Asset {id: 'dmz-045'})
      -[:OPENS]->(f2:NetworkFlow)-[:REACHES]->(a2:Asset {id: 'k8sprod-054'})
      -[:OPENS]->(f3:NetworkFlow)-[:REACHES]->(cj:Asset {id: 'datacrownjewels-001'})
RETURN i.id AS start, f1.port AS port_1, a1.id AS hop_1, f2.port AS port_2, a2.id AS hop_2,
       f3.port AS port_3, cj.id AS crown_jewel;

// 9. What removes it, and what each fix costs  (layer: synthetic)
// Each upgrade that removes Log4Shell, the system it applies to, and its hours of work.
MATCH (ra:RemediationAction)-[:REMEDIATES]->(:Advisory)-[:ALIASES]->(:CVE {id: 'CVE-2021-44228'})
MATCH (ra)-[:APPLIES_TO]->(s:SBOMComponent)<-[:RUNS]-(a:Asset)
RETURN ra.id AS upgrade, a.id AS asset, s.name AS component, ra.cost_hours AS hours
ORDER BY hours, upgrade;

// 10. The cheapest upgrades that take exploited bugs off the crown jewels  (layer: both)
// Beyond Log4Shell: every upgrade that removes an actively exploited (CISA KEV) bug from a crown jewel.
MATCH (a:Asset {is_crown_jewel: true})-[:RUNS]->(s:SBOMComponent)<-[:APPLIES_TO]-(ra:RemediationAction)
      -[:REMEDIATES]->(:Advisory)-[:ALIASES]->(c:CVE {in_kev: true})
RETURN a.id AS crown_jewel, ra.id AS upgrade, count(DISTINCT c) AS exploited_cves_removed,
       ra.cost_hours AS hours
ORDER BY hours, exploited_cves_removed DESC, crown_jewel LIMIT 8;
