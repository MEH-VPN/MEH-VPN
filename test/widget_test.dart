import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:meh_vpn/main.dart';

void main() {
  testWidgets('one-button UI: title, power button, connect label', (
    tester,
  ) async {
    await tester.pumpWidget(const MehApp());
    expect(find.text('مه'), findsOneWidget);
    expect(find.byIcon(Icons.power_settings_new_rounded), findsOneWidget);
    expect(find.text('وصل شو'), findsOneWidget);
    // No server list, no settings in v1.
    expect(find.byIcon(Icons.settings), findsNothing);
    expect(find.byType(ListView), findsNothing);
  });
}
