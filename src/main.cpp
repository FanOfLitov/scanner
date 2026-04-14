#include "PortScanner.hpp"
#include <boost/program_options.hpp>
#include <iostream>

namespace po = boost::program_options;

int main(int argc, char* argv[]) {
    po::options_description desc("Allowed options");
    desc.add_options()
        ("help,h", "produce help message")
        ("ip,i", po::value<std::string>()->default_value("127.0.0.1"), "target IP or hostname")
        ("ports,p", po::value<std::string>()->default_value("1-1024"), "port(s): e.g. 80, 1-1000")
        ("threads,t", po::value<int>()->default_value(100), "number of concurrent threads")
        ("timeout,e", po::value<uint8_t>()->default_value(2), "connection timeout in seconds")
        ("verbose,v", "verbose output (not used in this version)");

    po::variables_map vm;
    po::store(po::parse_command_line(argc, argv, desc), vm);
    po::notify(vm);

    if (vm.count("help")) {
        std::cout << desc << "\n"
                  << "Examples:\n"
                  << "  Scan common ports on localhost:\n"
                  << "    ./port_scanner -i 127.0.0.1 -p 1-1024\n"
                  << "  Full TCP port scan on a remote server:\n"
                  << "    ./port_scanner -i example.com -p 1-65535 -t 200 -e 3\n"
                  << "\n\033[1;31mIMPORTANT:\033[0m Scan only systems you own or have written permission to test.\n";
        return 0;
    }

    try {
        PortScanner scanner;
        scanner.set_options(vm["ip"].as<std::string>(),
                            vm["ports"].as<std::string>(),
                            vm["threads"].as<int>(),
                            vm["timeout"].as<uint8_t>());
        scanner.start();
        scanner.run();
    } catch (const std::exception& ex) {
        std::cerr << "Error: " << ex.what() << "\n";
        return 1;
    }
    return 0;
}
