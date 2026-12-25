class ApprovalFinding {
  const ApprovalFinding({
    required this.category,
    this.title,
    this.filePath,
    this.lineNumber,
    this.severity = 'medium',
    this.codeSnippet,
  });

  final String category;
  final String? title;
  final String? filePath;
  final int? lineNumber;
  final String severity;
  final String? codeSnippet;

  factory ApprovalFinding.fromJson(Map<String, dynamic> json) {
    return ApprovalFinding(
      category: (json['category'] ?? 'General') as String,
      title: json['title'] as String?,
      filePath: json['file_path'] as String?,
      lineNumber: (json['line_number'] as num?)?.toInt(),
      severity: (json['severity'] ?? 'medium') as String,
      codeSnippet: json['code_snippet'] as String?,
    );
  }
}

class PendingApprovalModel {
  const PendingApprovalModel({
    required this.approvalId,
    required this.installId,
    required this.agentId,
    required this.name,
    required this.version,
    required this.sha256,
    this.parent,
    required this.dependencyPath,
    this.hostname,
    required this.score,
    required this.topFindings,
    required this.reasons,
    required this.status,
    required this.requestedAt,
    required this.expiresAt,
  });

  final String approvalId;
  final String installId;
  final String agentId;
  final String name;
  final String version;
  final String sha256;
  final String? parent;
  final List<String> dependencyPath;
  final String? hostname;
  final double score;
  final List<ApprovalFinding> topFindings;
  final List<String> reasons;
  final String status;
  final DateTime requestedAt;
  final DateTime expiresAt;

  Duration get timeRemaining {
    final diff = expiresAt.difference(DateTime.now().toUtc());
    return diff.isNegative ? Duration.zero : diff;
  }

  bool get isExpired => status != 'pending' || timeRemaining == Duration.zero;

  factory PendingApprovalModel.fromJson(Map<String, dynamic> json) {
    final findingsRaw = json['top_findings'] as List<dynamic>? ?? [];
    final pathRaw = json['dependency_path'] as List<dynamic>? ?? [];
    final reasonsRaw = json['reasons'] as List<dynamic>? ?? [];

    return PendingApprovalModel(
      approvalId: (json['approval_id'] ?? '') as String,
      installId: (json['install_id'] ?? '') as String,
      agentId: (json['agent_id'] ?? '') as String,
      name: (json['name'] ?? '') as String,
      version: (json['version'] ?? '') as String,
      sha256: (json['sha256'] ?? '') as String,
      parent: json['parent'] as String?,
      dependencyPath: pathRaw.map((e) => e.toString()).toList(),
      hostname: json['hostname'] as String?,
      score: ((json['score'] ?? 0) as num).toDouble(),
      topFindings: findingsRaw
          .map((e) => ApprovalFinding.fromJson(e as Map<String, dynamic>))
          .toList(),
      reasons: reasonsRaw.map((e) => e.toString()).toList(),
      status: (json['status'] ?? 'pending') as String,
      requestedAt: DateTime.tryParse((json['requested_at'] ?? '') as String)?.toUtc() ??
          DateTime.now().toUtc(),
      expiresAt: DateTime.tryParse((json['expires_at'] ?? '') as String)?.toUtc() ??
          DateTime.now().toUtc(),
    );
  }
}
