class LaptopSessionModel {
  const LaptopSessionModel({
    required this.sessionId,
    required this.agentId,
    required this.uid,
    required this.startedAt,
    required this.expiresAt,
    this.endedAt,
    this.endedBy,
    required this.status,
  });

  final String sessionId;
  final String agentId;
  final String uid;
  final DateTime startedAt;
  final DateTime expiresAt;
  final DateTime? endedAt;
  final String? endedBy;
  final String status;

  bool get isActive =>
      status == 'active' &&
      endedAt == null &&
      expiresAt.isAfter(DateTime.now().toUtc());

  Duration get timeRemaining {
    final diff = expiresAt.difference(DateTime.now().toUtc());
    return diff.isNegative ? Duration.zero : diff;
  }

  factory LaptopSessionModel.fromJson(Map<String, dynamic> json) {
    return LaptopSessionModel(
      sessionId: (json['session_id'] ?? '') as String,
      agentId: (json['agent_id'] ?? '') as String,
      uid: (json['uid'] ?? '') as String,
      startedAt: DateTime.tryParse((json['started_at'] ?? '') as String)?.toUtc() ??
          DateTime.now().toUtc(),
      expiresAt: DateTime.tryParse((json['expires_at'] ?? '') as String)?.toUtc() ??
          DateTime.now().toUtc(),
      endedAt: json['ended_at'] != null
          ? DateTime.tryParse(json['ended_at'] as String)?.toUtc()
          : null,
      endedBy: json['ended_by'] as String?,
      status: (json['status'] ?? 'active') as String,
    );
  }
}
