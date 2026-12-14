import Darwin
import KeyBridgeShared

exit(MigrationCLI.run(Array(CommandLine.arguments.dropFirst())))
