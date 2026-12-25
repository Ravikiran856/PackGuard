import 'package:dio/dio.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:packguard/core/network/api_result.dart';
import 'package:packguard/features/devices/data/devices_repository.dart';
import 'package:packguard/features/devices/data/models/device_model.dart';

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
  test('getDevices decodes {"agents": [...]} with ISO timestamps', () async {
    final dio = Dio();
    dio.httpClientAdapter = _StubAdapter(
      (_) => ResponseBody.fromString(
        '{"agents":[{"agent_id":"agent-123","hostname":"workstation","os":"Windows","created_at":"2026-12-11T10:00:00Z","last_seen":"2026-12-11T12:30:00Z","revoked":false}]}',
        200,
        headers: {
          Headers.contentTypeHeader: ['application/json'],
        },
      ),
    );

    final repo = DevicesRepository(dio);
    final res = await repo.getDevices();

    expect(res, isA<ApiSuccess<List<DeviceModel>>>());
    final devices = (res as ApiSuccess<List<DeviceModel>>).data;
    expect(devices, hasLength(1));
    expect(devices.first.id, 'agent-123');
    expect(devices.first.hostname, 'workstation');
    expect(devices.first.os, 'Windows');
    expect(devices.first.createdAt, greaterThan(0));
    expect(devices.first.lastSeen, greaterThan(0));
    expect(devices.first.revoked, isFalse);
  });

  test('getDevices handles empty and null agents lists safely', () async {
    for (final payload in ['{"agents":[]}', '{"agents":null}', '{}']) {
      final dio = Dio();
      dio.httpClientAdapter = _StubAdapter(
        (_) => ResponseBody.fromString(
          payload,
          200,
          headers: {
            Headers.contentTypeHeader: ['application/json'],
          },
        ),
      );

      final repo = DevicesRepository(dio);
      final res = await repo.getDevices();

      expect(res, isA<ApiSuccess<List<DeviceModel>>>());
      expect((res as ApiSuccess<List<DeviceModel>>).data, isEmpty);
    }
  });

  test('getDevices returns ApiFailure on non-map response', () async {
    final dio = Dio();
    dio.httpClientAdapter = _StubAdapter(
      (_) => ResponseBody.fromString(
        '[]',
        200,
        headers: {
          Headers.contentTypeHeader: ['application/json'],
        },
      ),
    );

    final repo = DevicesRepository(dio);
    final res = await repo.getDevices();

    expect(res, isA<ApiFailure<List<DeviceModel>>>());
  });

  test('DeviceModel.fromJson handles null and missing fields safely', () {
    final model = DeviceModel.fromJson(<String, dynamic>{
      'agent_id': null,
      'hostname': null,
      'os': null,
      'created_at': '',
      'last_seen': null,
      'revoked': null,
    });

    expect(model.id, '');
    expect(model.hostname, 'Unknown Device');
    expect(model.os, 'Unknown OS');
    expect(model.createdAt, 0.0);
    expect(model.lastSeen, 0.0);
    expect(model.revoked, isFalse);
  });
}
