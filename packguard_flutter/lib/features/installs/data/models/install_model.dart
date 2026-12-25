double _parseDouble(dynamic value, [double fallback = 0.0]) {
  if (value is num) return value.toDouble();
  if (value is String) {
    final parsed = double.tryParse(value.trim());
    if (parsed != null) return parsed;
  }
  return fallback;
}

int _parseInt(dynamic value, [int fallback = 0]) {
  if (value is int) return value;
  if (value is num) return value.toInt();
  if (value is String) {
    final parsed = int.tryParse(value.trim()) ?? double.tryParse(value.trim())?.toInt();
    if (parsed != null) return parsed;
  }
  return fallback;
}

bool _parseBool(dynamic value, [bool fallback = false]) {
  if (value is bool) return value;
  if (value is num) return value != 0;
  if (value is String) {
    final lower = value.trim().toLowerCase();
    if (lower == 'true' || lower == '1') return true;
    if (lower == 'false' || lower == '0') return false;
  }
  return fallback;
}

double _parseTimestampSeconds(dynamic value) {
  if (value is num) return value.toDouble();
  if (value is String) {
    final trimmed = value.trim();
    if (trimmed.isEmpty) return 0.0;
    final numeric = double.tryParse(trimmed);
    if (numeric != null) return numeric;
    final dt = DateTime.tryParse(trimmed);
    if (dt != null) return dt.millisecondsSinceEpoch / 1000.0;
  }
  return 0.0;
}

class InstallAuditSummary {
  const InstallAuditSummary({
    required this.id,
    required this.userId,
    required this.agentId,
    required this.hostname,
    required this.timestamp,
    required this.requestedPackages,
    required this.allowed,
    required this.threshold,
    required this.overallScore,
    required this.itemsCount,
  });

  final String id;
  final String userId;
  final String agentId;
  final String hostname;
  final double timestamp;
  final List<String> requestedPackages;
  final bool allowed;
  final double threshold;
  final double overallScore;
  final int itemsCount;

  factory InstallAuditSummary.fromJson(Map<String, dynamic> json) {
    final rawAllowed = json['allowed'];
    final verdict = json['verdict']?.toString().toUpperCase();
    final allowed = rawAllowed != null
        ? _parseBool(rawAllowed)
        : (verdict == 'ALLOW');
    final rawRequested = json['requested_packages'] ?? json['requested'];
    return InstallAuditSummary(
      id: (json['id'] ?? json['install_id'] ?? '').toString(),
      userId: (json['user_id'] ?? json['uid'] ?? '').toString(),
      agentId: (json['agent_id'] ?? '').toString(),
      hostname: (json['hostname'] ?? 'laptop').toString(),
      timestamp: _parseTimestampSeconds(json['timestamp']),
      requestedPackages: rawRequested is List
          ? rawRequested.map((e) => e.toString()).toList()
          : const [],
      allowed: allowed,
      threshold: _parseDouble(json['threshold'], 20.0),
      overallScore: _parseDouble(json['overall_score'] ?? json['highest_risk'], 0.0),
      itemsCount: _parseInt(json['items_count'] ?? json['package_count'], 0),
    );
  }
}

class InstallDetailItem {
  const InstallDetailItem({
    required this.package,
    required this.version,
    required this.sha256,
    required this.score,
    required this.verdict,
    required this.reasons,
    this.scanId,
    this.cves = const [],
    this.findingsCount = 0,
  });

  final String package;
  final String version;
  final String sha256;
  final double score;
  final String verdict;
  final List<String> reasons;
  final String? scanId;
  final List<String> cves;
  final int findingsCount;

  factory InstallDetailItem.fromJson(Map<String, dynamic> json) {
    final rawReasons = json['reasons'];
    final rawCves = json['cves'];
    final rawFindings = json['findings_count'] ??
        (json['top_findings'] is List ? (json['top_findings'] as List).length : 0);
    return InstallDetailItem(
      package: (json['package'] ?? json['name'] ?? '').toString(),
      version: (json['version'] ?? '').toString(),
      sha256: (json['sha256'] ?? '').toString(),
      score: _parseDouble(json['score'], 0.0),
      verdict: (json['verdict'] ?? 'ALLOW').toString(),
      reasons: rawReasons is List ? rawReasons.map((e) => e.toString()).toList() : const [],
      scanId: json['scan_id']?.toString(),
      cves: rawCves is List ? rawCves.map((e) => e.toString()).toList() : const [],
      findingsCount: _parseInt(rawFindings, 0),
    );
  }
}

class InstallDetailModel {
  const InstallDetailModel({
    required this.id,
    required this.userId,
    required this.agentId,
    required this.hostname,
    required this.timestamp,
    required this.requestedPackages,
    required this.allowed,
    required this.threshold,
    required this.items,
  });

  final String id;
  final String userId;
  final String agentId;
  final String hostname;
  final double timestamp;
  final List<String> requestedPackages;
  final bool allowed;
  final double threshold;
  final List<InstallDetailItem> items;

  double get maxScore {
    if (items.isEmpty) return 0.0;
    return items.map((e) => e.score).reduce((a, b) => a > b ? a : b);
  }

  factory InstallDetailModel.fromJson(Map<String, dynamic> json) {
    final rawAllowed = json['allowed'];
    final verdict = json['verdict']?.toString().toUpperCase();
    final allowed = rawAllowed != null
        ? _parseBool(rawAllowed)
        : (verdict == 'ALLOW');
    final rawRequested = json['requested_packages'] ?? json['requested'];
    final rawItems = json['items'];
    return InstallDetailModel(
      id: (json['id'] ?? json['install_id'] ?? '').toString(),
      userId: (json['user_id'] ?? json['uid'] ?? '').toString(),
      agentId: (json['agent_id'] ?? '').toString(),
      hostname: (json['hostname'] ?? 'laptop').toString(),
      timestamp: _parseTimestampSeconds(json['timestamp']),
      requestedPackages: rawRequested is List
          ? rawRequested.map((e) => e.toString()).toList()
          : const [],
      allowed: allowed,
      threshold: _parseDouble(json['threshold'], 20.0),
      items: rawItems is List
          ? rawItems
              .whereType<Map>()
              .map((e) => InstallDetailItem.fromJson(Map<String, dynamic>.from(e)))
              .toList()
          : const [],
    );
  }
}
