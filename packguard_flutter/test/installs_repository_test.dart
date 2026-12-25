import 'dart:convert';

import 'package:dio/dio.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:packguard/core/network/api_result.dart';
import 'package:packguard/features/installs/data/installs_repository.dart';
import 'package:packguard/features/installs/data/models/install_model.dart';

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

void main() {
  test('InstallAuditSummary.fromJson parses backend /api/v1/installs payload with ISO timestamp', () {
    final summary = InstallAuditSummary.fromJson(<String, dynamic>{
      'install_id': 'inst-001',
      'agent_id': 'agent-1',
      'hostname': 'laptop-dev',
      'requested': ['requests'],
      'verdict': 'BLOCK',
      'allowed': false,
      'package_count': 5,
      'highest_risk': 15.0,
      'threshold': 5.0,
      'timestamp': '2026-12-23T12:00:00Z',
    });

    expect(summary.id, 'inst-001');
    expect(summary.agentId, 'agent-1');
    expect(summary.hostname, 'laptop-dev');
    expect(summary.requestedPackages, ['requests']);
    expect(summary.allowed, isFalse);
    expect(summary.itemsCount, 5);
    expect(summary.overallScore, closeTo(15.0, 0.001));
    expect(summary.threshold, closeTo(5.0, 0.001));
    expect(summary.timestamp, greaterThan(0));
  });

  test('InstallAuditSummary.fromJson handles numeric strings and nulls safely', () {
    final summary = InstallAuditSummary.fromJson(<String, dynamic>{
      'install_id': null,
      'user_id': null,
      'agent_id': null,
      'hostname': null,
      'timestamp': '1734950000.5',
      'requested_packages': null,
      'allowed': 'true',
      'threshold': '20.5',
      'overall_score': '12.25',
      'items_count': '3',
    });

    expect(summary.id, '');
    expect(summary.hostname, 'laptop');
    expect(summary.timestamp, closeTo(1734950000.5, 0.001));
    expect(summary.allowed, isTrue);
    expect(summary.threshold, closeTo(20.5, 0.001));
    expect(summary.overallScore, closeTo(12.25, 0.001));
    expect(summary.itemsCount, 3);
  });

  test('InstallsRepository.getInstalls and getInstallDetail decode backend responses', () async {
    final dio = Dio();
    dio.httpClientAdapter = _StubAdapter((options) {
      if (options.path.endsWith('/inst-001')) {
        return ResponseBody.fromString(
          jsonEncode({
            'install_id': 'inst-001',
            'agent_id': 'agent-1',
            'hostname': 'laptop-dev',
            'requested': ['requests'],
            'verdict': 'BLOCK',
            'allowed': false,
            'threshold': 5.0,
            'highest_risk': 15.0,
            'timestamp': '2026-12-23T12:00:00Z',
            'items': [
              {
                'name': 'requests',
                'version': '2.32.3',
                'sha256': 'abc',
                'score': 15.0,
                'verdict': 'BLOCK',
                'reasons': ['Risk >= threshold'],
                'top_findings': [
                  {'category': 'network', 'title': 'HTTP', 'severity': 'low'}
                ],
              }
            ],
          }),
          200,
          headers: {
            Headers.contentTypeHeader: ['application/json'],
          },
        );
      }

      return ResponseBody.fromString(
        jsonEncode({
          'items': [
            {
              'install_id': 'inst-001',
              'agent_id': 'agent-1',
              'hostname': 'laptop-dev',
              'requested': ['requests'],
              'verdict': 'BLOCK',
              'allowed': false,
              'package_count': 5,
              'highest_risk': 15.0,
              'threshold': 5.0,
              'timestamp': '2026-12-23T12:00:00Z',
            }
          ],
          'next_cursor': null,
        }),
        200,
        headers: {
          Headers.contentTypeHeader: ['application/json'],
        },
      );
    });

    final repo = InstallsRepository(dio);
    final listRes = await repo.getInstalls();
    expect(listRes, isA<ApiSuccess<List<InstallAuditSummary>>>());
    final items = (listRes as ApiSuccess<List<InstallAuditSummary>>).data;
    expect(items, hasLength(1));
    expect(items.first.id, 'inst-001');
    expect(items.first.itemsCount, 5);

    final detailRes = await repo.getInstallDetail('inst-001');
    expect(detailRes, isA<ApiSuccess<InstallDetailModel>>());
    final detail = (detailRes as ApiSuccess<InstallDetailModel>).data;
    expect(detail.items, hasLength(1));
    expect(detail.items.first.package, 'requests');
    expect(detail.items.first.findingsCount, 1);
  });
}
