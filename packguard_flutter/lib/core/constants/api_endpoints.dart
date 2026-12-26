
/// REST paths under `/api/v1`. Keep in one place so screens never hardcode URLs.
class ApiEndpoints {
  ApiEndpoints._();

  /// Android emulator → host machine. Physical device: use your LAN IP.
  static const String baseUrl = String.fromEnvironment(
    'API_BASE_URL',
    defaultValue: 'http://10.228.251.209:8000/api/v1',
  );

  static const String health = '/health';
  static const String signup = '/auth/signup';
  static const String login = '/auth/login';
  static const String packageSearch = '/packages/search';
  static const String scanPackage = '/scan/package';
  static const String scanHistory = '/scan/history';
  static const String rescanCheck = '/scan/rescan-check';

  // Device linking & install gate endpoints (Phase 1)
  static const String linkStart = '/link/start';
  static const String linkConfirm = '/link/confirm';
  static const String agents = '/agents';
  static String agent(String id) => '/agents/$id';
  static const String sessions = '/sessions';
  static String session(String id) => '/sessions/$id';
  static const String approvals = '/approvals';
  static String approvalDetail(String id) => '/approvals/$id';
  static const String registerFcm = '/devices/fcm';
  static const String policy = '/policy';
  static const String audit = '/audit';
  static const String installs = '/installs';
  static String installDetail(String id) => '/installs/$id';

  static String dependencyGraph(String packageName) =>
      '/scan/dependency-graph/$packageName';

  static String scanReportPdf(String scanId) =>
      '/scan/report/$scanId/pdf';
}
