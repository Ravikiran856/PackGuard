import 'dart:async';
import 'dart:convert';

import 'package:dio/dio.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:packguard/core/network/api_result.dart';
import 'package:packguard/features/graph/application/graph_providers.dart';
import 'package:packguard/features/graph/presentation/dependency_graph_screen.dart';
import 'package:packguard/features/scan/data/models/scan_models.dart';
import 'package:packguard/features/scan/data/scan_repository.dart';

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
  test('DependencyGraphData.fromJson parses nodes, edges, and numeric strings safely', () {
    final graph = DependencyGraphData.fromJson(<String, dynamic>{
      'graphId': 'g-123',
      'rootPackage': 'requests',
      'rootVersion': '2.32.3',
      'maxDepth': '3',
      'nodes': [
        {
          'id': 'n1',
          'label': 'requests',
          'packageName': 'requests',
          'version': '2.32.3',
          'riskLevel': 'safe',
          'riskScore': '4.5',
          'risk_color': '#15803D',
          'inDegree': '0',
          'degreeCentrality': '0.5',
          'depthInTree': '0',
        },
        {
          'id': 'n2',
          'label': 'urllib3',
          'packageName': 'urllib3',
          'version': '2.2.2',
          'riskLevel': 'safe',
          'riskScore': 2.0,
          'inDegree': 1,
          'depthInTree': 1,
        },
      ],
      'edges': [
        {'source': 'n1', 'target': 'n2'},
        {'from': 'n2', 'to': 'n1'},
      ],
    });

    expect(graph.graphId, 'g-123');
    expect(graph.maxDepth, 3);
    expect(graph.nodes, hasLength(2));
    expect(graph.nodes.first.riskScore, closeTo(4.5, 0.001));
    expect(graph.edges, hasLength(2));
    expect(graph.edges[1].source, 'n2');
    expect(graph.edges[1].target, 'n1');
  });

  test('computeGraphLayout handles multiple and circular dependencies without looping', () {
    const graph = DependencyGraphData(
      graphId: 'cycle-test',
      rootPackage: 'pkg-a',
      rootVersion: '1.0.0',
      nodes: [
        GraphNodeData(
          id: 'n1',
          label: 'pkg-a',
          packageName: 'pkg-a',
          version: '1.0.0',
          riskLevel: 'safe',
          riskScore: 1.0,
          riskColor: '#15803D',
        ),
        GraphNodeData(
          id: 'n2',
          label: 'pkg-b',
          packageName: 'pkg-b',
          version: '1.0.0',
          riskLevel: 'suspicious',
          riskScore: 25.0,
          riskColor: '#B45309',
        ),
        GraphNodeData(
          id: 'n3',
          label: 'pkg-c',
          packageName: 'pkg-c',
          version: '1.0.0',
          riskLevel: 'safe',
          riskScore: 5.0,
          riskColor: '#15803D',
        ),
      ],
      edges: [
        GraphEdgeData(source: 'n1', target: 'n2'),
        GraphEdgeData(source: 'n2', target: 'n3'),
        GraphEdgeData(source: 'n3', target: 'n1'), // cycle
        GraphEdgeData(source: 'n2', target: 'n2'), // self-loop
      ],
    );

    final layout = computeGraphLayout(graph);
    expect(layout.positions.keys, containsAll(['n1', 'n2', 'n3']));
    expect(layout.positions['n1']!.dy, lessThan(layout.positions['n2']!.dy));
    expect(layout.positions['n2']!.dy, lessThan(layout.positions['n3']!.dy));
  });

  test('ScanRepository.getDependencyGraph returns ApiSuccess and ApiFailure appropriately', () async {
    final dio = Dio();
    dio.httpClientAdapter = _StubAdapter((_) => ResponseBody.fromString(
          jsonEncode({
            'graphId': 'g-ok',
            'rootPackage': 'requests',
            'rootVersion': '2.32.3',
            'nodes': [
              {
                'id': 'n1',
                'label': 'requests',
                'packageName': 'requests',
                'version': '2.32.3',
                'riskLevel': 'safe',
                'riskScore': 2.0,
                'risk_color': '#15803D',
              }
            ],
            'edges': [],
          }),
          200,
          headers: {
            Headers.contentTypeHeader: ['application/json'],
          },
        ));

    final repo = ScanRepository(dio);
    final ok = await repo.getDependencyGraph('requests');
    expect(ok, isA<ApiSuccess<DependencyGraphData>>());
    expect((ok as ApiSuccess<DependencyGraphData>).data.nodes, hasLength(1));

    dio.httpClientAdapter = _StubAdapter(
      (options) => throw DioException(
        requestOptions: options,
        type: DioExceptionType.connectionTimeout,
        message: 'Timeout',
      ),
    );
    final connErr = await repo.getDependencyGraph('requests');
    expect(connErr, isA<ApiFailure<DependencyGraphData>>());
    expect((connErr as ApiFailure).message, contains('Connection timed out'));

    dio.httpClientAdapter = _StubAdapter(
      (options) => throw DioException(
        requestOptions: options,
        type: DioExceptionType.receiveTimeout,
        message: 'Receive timeout',
      ),
    );
    final recvErr = await repo.getDependencyGraph('requests');
    expect(recvErr, isA<ApiFailure<DependencyGraphData>>());
    expect((recvErr as ApiFailure).message, contains('Dependency graph generation timed out'));

    // Verify CancelToken cancellation and 60s receiveTimeout option
    late RequestOptions capturedOptions;
    dio.httpClientAdapter = _StubAdapter((options) {
      capturedOptions = options;
      throw DioException(
        requestOptions: options,
        type: DioExceptionType.cancel,
      );
    });
    final cancelToken = CancelToken();
    final cancelErr = await repo.getDependencyGraph('requests', cancelToken: cancelToken);
    expect(capturedOptions.receiveTimeout, const Duration(seconds: 60));
    expect(cancelErr, isA<ApiFailure<DependencyGraphData>>());
    expect((cancelErr as ApiFailure).message, 'Graph request cancelled');
  });

  testWidgets('DependencyGraphScreen renders loading state', (tester) async {
    final pendingCompleter = Completer<DependencyGraphData>();
    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          dependencyGraphProvider('requests').overrideWith((ref) => pendingCompleter.future),
        ],
        child: const MaterialApp(home: DependencyGraphScreen(packageName: 'requests')),
      ),
    );
    expect(find.byType(CircularProgressIndicator), findsOneWidget);
  });

  testWidgets('DependencyGraphScreen renders empty state', (tester) async {
    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          dependencyGraphProvider('empty-pkg').overrideWith(
            (ref) async => const DependencyGraphData(
              graphId: 'g-empty',
              rootPackage: 'empty-pkg',
              rootVersion: '1.0.0',
              nodes: [],
              edges: [],
            ),
          ),
        ],
        child: const MaterialApp(home: DependencyGraphScreen(packageName: 'empty-pkg')),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('No dependencies found for this package.'), findsOneWidget);
  });

  testWidgets('DependencyGraphScreen renders error state with Retry', (tester) async {
    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          dependencyGraphProvider('bad-pkg').overrideWith(
            (ref) async => throw Exception('Backend timeout'),
          ),
        ],
        child: const MaterialApp(home: DependencyGraphScreen(packageName: 'bad-pkg')),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.textContaining('Backend timeout'), findsOneWidget);
    expect(find.text('Retry'), findsOneWidget);
  });

  testWidgets('DependencyGraphScreen renders nodes and circular edges', (tester) async {
    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          dependencyGraphProvider('requests').overrideWith(
            (ref) async => const DependencyGraphData(
              graphId: 'g-data',
              rootPackage: 'requests',
              rootVersion: '2.32.3',
              nodes: [
                GraphNodeData(
                  id: 'n1',
                  label: 'requests',
                  packageName: 'requests',
                  version: '2.32.3',
                  riskLevel: 'safe',
                  riskScore: 3.0,
                  riskColor: '#15803D',
                ),
                GraphNodeData(
                  id: 'n2',
                  label: 'urllib3',
                  packageName: 'urllib3',
                  version: '2.2.2',
                  riskLevel: 'safe',
                  riskScore: 2.0,
                  riskColor: '#15803D',
                ),
              ],
              edges: [
                GraphEdgeData(source: 'n1', target: 'n2'),
                GraphEdgeData(source: 'n2', target: 'n1'),
              ],
            ),
          ),
        ],
        child: const MaterialApp(home: DependencyGraphScreen(packageName: 'requests')),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('requests'), findsOneWidget);
    expect(find.text('urllib3'), findsOneWidget);
  });
}
