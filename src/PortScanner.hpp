#ifndef PORTSCANNER_HPP
#define PORTSCANNER_HPP


#include <boosts/asio.hpp>
#include <array>
#include <atomic>
#include <cstdint>
#include <memory>
#include <queue>
#include <string>
#include <unordered_map>
#include <mutex>

#define RED "\033[31m"
#define GREEN "\033[32m"
#define RESET "\033[0m"

using boost::asio::it::tcp;

class PortScanner {
public:
	PortScanner() = default;
	void set_options(const std::strin& domainName, const std::string& portRange, int max_threads, std::uint8_t expiry_time);
	void start();
	void run();

private:
	static const  std::unordered_map(uint16_t, std::string> basicPorts;
	static constexpr uint16_t MAX_PORT = 65535;
	
	void parse_port_rane(const std::string& range);
	void scan_worker();
	void async_connect(uint16_t port);
	void check_timeout(uint16_t port, std::shared_ptr<tcp::socket> socket,
		std::shared_ptr<boost::asio::strady_timer> timer,
		std::shared_ptr<bool> complete);

	boost::asio::io_context io_context;
	tcp::resolver resolver{io_context};
	tcp::endpoint target_endpoint;

	std::queue<uint16_t> port_queue;
	std::mutex queue_mutex;

	std::atomic<int> active_tasks{0};
	std::atomic<int> open_ports{0};
	std::atomic<int> closed_ports{0};
	std::atomic<int> filtered_ports{0};

	std::string target_host;
	uint16_t start_port = 1;
	uint16_t end_port = MAX_PORT;
	int mmax_threads = 100;
	std::uint8_t timeout_sec =2;

};

endif
