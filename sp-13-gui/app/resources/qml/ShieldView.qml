import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15

Rectangle {
    color: "#0A0E17"

    TabBar {
        id: shieldTabBar
        anchors.top: parent.top
        anchors.left: parent.left
        anchors.right: parent.right
        background: Rectangle { color: "#11161D" }

        Tab { text: "Deception Mesh"; }
        Tab { text: "Code Mutation"; }
        Tab { text: "Predictive GAN"; }
    }

    StackLayout {
        anchors.top: shieldTabBar.bottom
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        anchors.margins: 24
        currentIndex: shieldTabBar.currentIndex

        // Deception Mesh
        ColumnLayout {
            spacing: 16
            RowLayout {
                Text { text: "Deception Mesh"; color: "#E0E4EA"; font.pixelSize: 18; font.bold: true }
                Item { Layout.fillWidth: true }
                Button { text: "Rotate Decoys"; onClicked: shieldController.rotateDecoys() }
            }
            GridLayout {
                columns: 3; columnSpacing: 16; rowSpacing: 16
                MetricCard { title: "CANARY FILES"; value: shieldController.deceptionStatus.canary_files_count.toString() }
                MetricCard { title: "FAKE CREDENTIALS"; value: shieldController.deceptionStatus.fake_credentials_count.toString() }
                MetricCard { title: "BOGUS TGTs"; value: shieldController.deceptionStatus.bogus_tgts_count.toString() }
                MetricCard { title: "DECOY REGISTRY"; value: shieldController.deceptionStatus.decoy_registry_count.toString() }
                MetricCard { title: "ATTACKER SESSIONS"; value: shieldController.deceptionStatus.attacker_sessions_captured.toString() }
                MetricCard { title: "ACCESSES TODAY"; value: shieldController.deceptionStatus.canary_accesses_today.toString() }
            }
        }

        // Code Mutation
        ColumnLayout {
            spacing: 16
            RowLayout {
                Text { text: "Code Mutation Engine"; color: "#E0E4EA"; font.pixelSize: 18; font.bold: true }
                Item { Layout.fillWidth: true }
                Button { text: "Force Cycle"; onClicked: shieldController.forceMutation() }
            }
            GridLayout {
                columns: 3; columnSpacing: 16; rowSpacing: 16
                MetricCard { title: "MODE"; value: shieldController.mutationStatus.mode }
                MetricCard { title: "COVERAGE"; value: shieldController.mutationStatus.coverage_percent + "%" }
                MetricCard { title: "FILES PROTECTED"; value: shieldController.mutationStatus.files_protected.toString() }
                MetricCard { title: "MUTATIONS TODAY"; value: shieldController.mutationStatus.mutations_today.toString() }
                MetricCard { title: "EQUIVALENCE"; value: shieldController.mutationStatus.equivalence_verified + "/" + shieldController.mutationStatus.mutations_today }
                MetricCard { title: "INTERVAL"; value: shieldController.mutationStatus.interval_minutes + " min" }
            }
        }

        // Predictive GAN
        ColumnLayout {
            spacing: 16
            RowLayout {
                Text { text: "Predictive GAN Engine"; color: "#E0E4EA"; font.pixelSize: 18; font.bold: true }
                Item { Layout.fillWidth: true }
                Button { text: "Start Training"; onClicked: shieldController.startGanTraining() }
            }
            GridLayout {
                columns: 3; columnSpacing: 16; rowSpacing: 16
                MetricCard { title: "GENERATOR"; value: shieldController.ganStatus.generator_ready ? "● Ready" : "○ Not Ready"; accentColor: shieldController.ganStatus.generator_ready ? "#00E676" : "#FF5252" }
                MetricCard { title: "DISCRIMINATOR"; value: shieldController.ganStatus.discriminator_ready ? "● Ready" : "○ Not Ready"; accentColor: shieldController.ganStatus.discriminator_ready ? "#00E676" : "#FF5252" }
                MetricCard { title: "VARIANTS TODAY"; value: shieldController.ganStatus.variants_generated_today.toString() }
                MetricCard { title: "EVASION RATE"; value: shieldController.ganStatus.evasion_rate_percent + "%"; accentColor: "#FF5252" }
                MetricCard { title: "GAPS IDENTIFIED"; value: shieldController.ganStatus.gaps_identified.toString(); accentColor: "#FFD600" }
                MetricCard { title: "MODEL VERSION"; value: shieldController.ganStatus.model_version }
            }
        }
    }
}
