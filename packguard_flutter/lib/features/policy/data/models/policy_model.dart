class PolicyModel {
  const PolicyModel({
    required this.threshold,
    required this.mode,
    required this.failMode,
    required this.allowlist,
    required this.denylist,
    required this.maxSession,
  });

  final double threshold;
  final String mode; // "strict" | "approval"
  final String failMode; // "closed" | "open"
  final List<String> allowlist;
  final List<String> denylist;
  final String maxSession; // "30m" | "1h" | "4h" | "8h"

  PolicyModel copyWith({
    double? threshold,
    String? mode,
    String? failMode,
    List<String>? allowlist,
    List<String>? denylist,
    String? maxSession,
  }) {
    return PolicyModel(
      threshold: threshold ?? this.threshold,
      mode: mode ?? this.mode,
      failMode: failMode ?? this.failMode,
      allowlist: allowlist ?? this.allowlist,
      denylist: denylist ?? this.denylist,
      maxSession: maxSession ?? this.maxSession,
    );
  }

  factory PolicyModel.fromJson(Map<String, dynamic> json) {
    return PolicyModel(
      threshold: ((json['threshold'] ?? 20.0) as num).toDouble(),
      mode: (json['mode'] ?? 'strict') as String,
      failMode: (json['fail_mode'] ?? 'closed') as String,
      allowlist: (json['allowlist'] as List<dynamic>? ?? [])
          .map((e) => e.toString())
          .toList(),
      denylist: (json['denylist'] as List<dynamic>? ?? [])
          .map((e) => e.toString())
          .toList(),
      maxSession: (json['max_session'] ?? '8h') as String,
    );
  }

  Map<String, dynamic> toJson() => {
        'threshold': threshold,
        'mode': mode,
        'fail_mode': failMode,
        'allowlist': allowlist,
        'denylist': denylist,
        'max_session': maxSession,
      };
}
