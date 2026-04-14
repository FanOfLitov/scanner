#include "PortScanner.hpp"
#include <boost/asio/steady_timer.hpp>
#include <iostream>
#include <thread>
#include <chrono>

const std::unordered_map<uint16_t, std::string> PortScanner::basicPorts = {
    {21, "FTP"}, {22, "SSH"}, {23, "Telnet"}, {25, "SMTP"}, {53, "DNS"},
    {80, "HTTP"}, {110, "POP3"}, {143, "IMAP"}, {443, "HTTPS"}, {445, "SMB"},
    {3306, "MySQL"}, {3389, "RDP"}, {5432, "PostgreSQL"}, {6379, "Redis"}
};

void PortScanner::parse_port_range(const std::string& range) {
    auto dash_pos = range.find('-');
    if (dash_pos == std::string::npos) {
        // Single port: e.g., "80"
        int p = std::stoi(range);
        if (p < 1 || p > MAX_PORT) throw std::out_of_range("Port out of range");
        start_port = end_port = static_cast<uint16_t>(p);
    } else {
        int start = std::stoi(range.substr(0, dash_pos));
        int end   = std::stoi(range.substr(dash_pos + 1));
        if (start < 1 || end > MAX_PORT || start > end)
            throw std::invalid_argument("Invalid port range");
        start_port = static_cast<uint16_t>(start);
        end_port   = static_cast<uint16_t>(end);
    }
}

void PortScanner::set_options(const std::string& domainName, const std::string& portRange,
                              int max_threads, std::uint8_t expiry_time) {
    target_host = domainName;
    max_threads = max_threads;
    timeout_sec = expiry_time;
    parse_port_range(portRange);

    // Resolve hostname to IP (throws on error)
    auto results = resolver.resolve(target_host, "");
    target_endpoint = *results.begin();
}

void PortScanner::start() {
    // Fill the queue with ports to scan
    {
        std::lock_guard<std::mutex> lock(queue_mutex);
        for (uint16_t p = start_port; p <= end_port; ++p)
            port_queue.push(p);
    }

    // Launch worker threads
    for (int i = 0; i < max_threads; ++i) {
        std::thread([this]() { scan_worker(); }).detach();
    }

    // Run the io_context on the main thread – it will process all async operations
    io_context.run();
}

void PortScanner::scan_worker() {
    while (true) {
        uint16_t port;
        {
            std::lock_guard<std::mutex> lock(queue_mutex);
            if (port_queue.empty()) break;
            port = port_queue.front();
            port_queue.pop();
        }
        active_tasks++;
        async_connect(port);
    }
}

void PortScanner::async_connect(uint16_t port) {
    auto socket = std::make_shared<tcp::socket>(io_context);
    auto timer  = std::make_shared<boost::asio::steady_timer>(io_context);
    auto complete = std::make_shared<bool>(false);

    tcp::endpoint ep(target_endpoint.address(), port);

    // Set timeout
    timer->expires_after(std::chrono::seconds(timeout_sec));
    timer->async_wait([this, port, socket, timer, complete](boost::system::error_code ec) {
        if (!ec && !*complete) {
            *complete = true;
            boost::system::error_code ignore;
            socket->close(ignore);
            std::cout << port << "\t" << "FILTERED\t---\t---\n";
            filtered_ports++;
            active_tasks--;
        }
    });

    // Attempt connection
    socket->async_connect(ep, [this, port, socket, timer, complete](boost::system::error_code ec) {
        if (*complete) return;
        *complete = true;
        timer->cancel();

        // Service name lookup
        std::string service = "---";
        auto it = basicPorts.find(port);
        if (it != basicPorts.end()) service = it->second;

        if (!ec) {
            // Connection succeeded – try to read a banner
            auto buffer = std::make_shared<std::array<char, 256>>();
            socket->async_read_some(boost::asio::buffer(*buffer),
                [this, port, buffer, service](boost::system::error_code ec, std::size_t len) {
                    std::string banner = (ec || len == 0) ? "---" : std::string(buffer->data(), len);
                    // Remove non‑printable characters for cleaner output
                    banner.erase(std::remove_if(banner.begin(), banner.end(),
                        [](char c) { return !std::isprint(static_cast<unsigned char>(c)); }),
                        banner.end());
                    std::cout << port << "\t" << GREEN "OPEN" RESET << "\t"
                              << service << "\t" << banner << "\n";
                    open_ports++;
                    active_tasks--;
                });
        } else if (ec == boost::asio::error::connection_refused) {
            std::cout << port << "\t" << RED "CLOSED" RESET << "\t" << service << "\t---\n";
            closed_ports++;
            active_tasks--;
        } else {
            // Other error (e.g., network unreachable) – treat as filtered
            std::cout << port << "\tFILTERED\t" << service << "\t---\n";
            filtered_ports++;
            active_tasks--;
        }
    });
}

void PortScanner::run() {
    std::cout << "PORT\tSTATE\tSERVICE\tBANNER\n";
    // run() is called after start() – io_context::run() blocks until all work is done.
    // We must ensure that we wait for all active tasks to finish.
    while (active_tasks > 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    std::cout << "\n=== Summary ===\n";
    std::cout << "Open ports:     " << open_ports << "\n";
    std::cout << "Closed ports:   " << closed_ports << "\n";
    std::cout << "Filtered ports: " << filtered_ports << "\n";
}
