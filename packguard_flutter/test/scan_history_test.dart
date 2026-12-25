import 'dart:convert';

import 'package:dio/dio.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:packguard/core/network/api_result.dart';
import 'package:packguard/core/session/session_provider.dart';
import 'package:packguard/features/dashboard/application/dashboard_providers.dart';
import 'package:packguard/features/history/application/history_notifier.dart';
import 'package:packguard/features/scan/data/models/scan_models.dart';
import 'package:packguard/features/scan/data/scan_repository.dart';
import 'package:shared_preferences/shared_preferences.dart';

class _StubAdapter implements HttpClientAdapter {
  _StubAdapter(this._responder);

  final ResponseBody Function(RequestOptions options) _responder;

  @override
  Future<ResponseBody> fetch(
    RequestOptions options,
    Stream<List<int>>? requestStream,
    Future<void>? cancelFuture,
  ) async {
    return _responder(options);
  }

  @override
  void close({bool force = false}) {}
}

class _AuthenticatedSession extends SessionNotifier {
  @override
  SessionState build() => const SessionState(
        uid: 'user-123',
        email: 'user@example.com',
        idToken: 'test-token',
      );
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  setUp(() {
    SharedPreferences.setMockInitialValues({});
  });

  test('CLI scan from GET /api/v1/scan/history appears in both Dashboard and Scan History', () async {
    final requestedPaths = <String>[];
    final dio = Dio();
    dio.httpClientAdapter = _StubAdapter((options) {
      requestedPaths.add(options.path);
      return ResponseBody.fromString(
        jsonEncode({
          'items': [
            {
              'scan_id': 'cli-scan-001',
              'type': 'cli_install',
              'package_name': 'requests',
              'requirements_filename': null,
              'package_count': 1,
              'overall_risk_level': 'high_risk',
              'overall_risk_score': 0.87,
              'created_at': '2026-12-12T04:00:00Z',
            },
          ],
          'next_cursor': null,
        }),
        200,
        headers: {
          Headers.contentTypeHeader: ['application/json'],
        },
      );
    });

    final repo = ScanRepository(dio);
    final container = ProviderContainer(
      overrides: [
        scanRepositoryProvider.overrideWithValue(repo),
        sessionProvider.overrideWith(_AuthenticatedSession.new),
      ],
    );
    addTearDown(container.dispose);

    final dashboardItems = await container.read(dashboardHistoryProvider.future);
    expect(dashboardItems, hasLength(1));
    expect(dashboardItems.first.scanId, 'cli-scan-001');
    expect(dashboardItems.first.type, 'cli_install');
    expect(dashboardItems.first.displayName, 'requests');
    expect(dashboardItems.first.overallRiskScore, closeTo(0.87, 0.0001));

    await container.read(historyNotifierProvider.notifier).loadHistory(refresh: true);
    final historyState = container.read(historyNotifierProvider);

    expect(historyState.error, isNull);
    expect(historyState.items, hasLength(1));
    expect(historyState.items.first.scanId, dashboardItems.first.scanId);
    expect(historyState.items.first.displayName, dashboardItems.first.displayName);
    expect(historyState.items.first.overallRiskLevel, 'high_risk');
    expect(historyState.items.first.overallRiskScore, closeTo(0.87, 0.0001));
    expect(requestedPaths, everyElement('/scan/history'));
  });

  test('HistoryNotifier refreshes and picks up new CLI scan after empty initial state', () async {
    var callCount = 0;
    final dio = Dio();
    dio.httpClientAdapter = _StubAdapter((_) {
      callCount++;
      final items = callCount == 1
          ? <Map<String, dynamic>>[]
          : <Map<String, dynamic>>[
              {
                'scan_id': 'cli-scan-002',
                'type': 'cli_install',
                'package_name': 'evil-pkg',
                'package_count': 1,
                'overall_risk_level': 'suspicious',
                'overall_risk_score': 0.62,
                'created_at': '2026-12-12T04:15:00Z',
              },
            ];
      return ResponseBody.fromString(
        jsonEncode({'items': items, 'next_cursor': null}),
        200,
        headers: {
          Headers.contentTypeHeader: ['application/json'],
        },
      );
    });

    final repo = ScanRepository(dio);
    final container = ProviderContainer(
      overrides: [
        scanRepositoryProvider.overrideWithValue(repo),
        sessionProvider.overrideWith(_AuthenticatedSession.new),
      ],
    );
    addTearDown(container.dispose);

    await container.read(historyNotifierProvider.notifier).loadHistory(refresh: true);
    expect(container.read(historyNotifierProvider).items, isEmpty);

    await container.read(historyNotifierProvider.notifier).loadHistory(refresh: true);
    final refreshed = container.read(historyNotifierProvider);
    expect(refreshed.items, hasLength(1));
    expect(refreshed.items.first.scanId, 'cli-scan-002');
    expect(refreshed.items.first.displayName, 'evil-pkg');
  });

  test('ScanRepository.fetchHistory returns ApiFailure and HistoryNotifier surfaces error when uncached', () async {
    final dio = Dio();
    dio.httpClientAdapter = _StubAdapter(
      (options) => throw DioException(
        requestOptions: options,
        type: DioExceptionType.connectionError,
        message: 'Network unreachable',
      ),
    );

    final repo = ScanRepository(dio);
    final directResult = await repo.fetchHistory();
    expect(directResult, isA<ApiFailure<List<HistoryItem>>>());

    final container = ProviderContainer(
      overrides: [
        scanRepositoryProvider.overrideWithValue(repo),
        sessionProvider.overrideWith(_AuthenticatedSession.new),
      ],
    );
    addTearDown(container.dispose);

    await container.read(historyNotifierProvider.notifier).loadHistory(refresh: true);
    final state = container.read(historyNotifierProvider);
    expect(state.items, isEmpty);
    expect(state.error, isNotNull);
  });
}
