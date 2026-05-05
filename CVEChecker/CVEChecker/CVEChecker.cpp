#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <algorithm>
#include <cctype>
#include <nlohmann/json.hpp>

using json = nlohmann::json; // имя джсон для удобства
struct CVE {
    std::string id;
    std::string description;
    std::string library;
    std::string version;
    std::string severity;
}; // Фулл структура экей шаблон для хранения 
std::vector<CVE> loadCVEs(const std::string& filename) {
    std::vector<CVE> cves; // пустой вектор для хранения уязвимостей
    std::ifstream file(filename); // файл для чтения

    if (!file.is_open()) {
        std::cout << "ОШИБКА: Не могу открыть файл " << filename << std::endl;
        std::cout << "Убедитесь, что файл лежит в папке с программой" << std::endl;
        return cves;
    } // Проверяем: удалось ли открыть файл?
    json data; // Создаем объект джсон для хранения данных из файла
    file >> data; // Читаем содержимое файла и парсим как джсон

    // Цикл по каждому элементу массива "cves" внутри JSON
    for (const auto& item : data["cves"]) {
        CVE cve;
        cve.id = item.value("id", "Неизвестно");
        cve.description = item.value("description", "Нет описания");
        cve.library = item.value("library", "Неизвестно");
        cve.version = item.value("version", "Неизвестно");
        cve.severity = item.value("severity", "Неизвестно");
        cves.push_back(cve);
    } // вытаскивает айди, название, описание и тд.
    return cves;
}

// Функция поиска уязвимостей по названию библиотеки
// Принимает: вектор со всеми CVE (cves) и название для поиска (libraryName)
// Возвращает: вектор с найденными уязвимостями
std::vector<CVE> findCVEs(const std::vector<CVE>& cves, const std::string& libraryName) {
    std::vector<CVE> result; // Создаем пустой вектор для результатов поиска

    
    std::string searchName = libraryName;
    std::transform(searchName.begin(), searchName.end(), searchName.begin(), ::tolower);
    
    for (const auto& cve : cves) {
        std::string cveLibrary = cve.library;
        std::transform(cveLibrary.begin(), cveLibrary.end(), cveLibrary.begin(), ::tolower);

        if (cveLibrary.find(searchName) != std::string::npos) {
            result.push_back(cve);
        }
    }     // Проверяем: содержится ли искомое название внутри названия библиотеки?
        // npos означает "не найдено"
        // Если да - добавляем уязвимость в результаты

    return result;
}

// Проверяем есть ли такие результаты если нет то у-ти не найдены
void printResults(const std::vector<CVE>& results) {
    if (results.empty()) {
        std::cout << " Уязвимости не найдены для этой библиотеки." << std::endl;
        return;
    }
  
    std::cout << "\n НАЙДЕНО УЯЗВИМОСТЕЙ: " << results.size() << std::endl;

    // Цикл по ввыводу колво уязвимостей и ввывод айди .... тд.
    for (size_t i = 0; i < results.size(); i++) {
        std::cout << "\n УЯЗВИМОСТЬ #" << (i + 1) << std::endl;
        std::cout << "   ID: " << results[i].id << std::endl;
        std::cout << "   Библиотека: " << results[i].library << std::endl;
        std::cout << "   Версии: " << results[i].version << std::endl;
        std::cout << "   Описание: " << results[i].description << std::endl;
        std::cout << "   Критичность: " << results[i].severity << std::endl;
    }
}
// Главная функция что выдаёт при входе
int main() {
    setlocale(LC_ALL, "Russian"); 

    std::cout << "CVE CHECKER - Поиск уязвимостей библиотек" << std::endl;
    std::cout << "Разработчик: Колеватов К.С." << std::endl;
    std::cout << "Группа: М3О-221БВ-24" << std::endl;

    // Загружает базу данных джсон
    std::vector<CVE> cveDatabase = loadCVEs("CVE_list.json");

    // Проверка правильно ли загрузило файл джсон
    if (cveDatabase.empty()) {
        std::cout << "Нет данных об уязвимостях. Проверьте файл CVE_list.json" << std::endl;
        std::cout << "Нажмите Enter для выхода...";
        std::cin.get();
        return 1;
    }
    // ВВодим кол-во загруженных записей с 
    std::cout << " Загружено " << cveDatabase.size() << " записей об уязвимостях\n" << std::endl;

    // Цикл пока пользователь не напишет выход
    while (true) {
        std::cout << "\n----------------------------------------" << std::endl;
        std::cout << "Введите название библиотеки для поиска" << std::endl;
        std::cout << "(или 'выход' для завершения): ";

        std::string libraryName;
        std::getline(std::cin, libraryName);

        //Проверка на выход
        if (libraryName == "выход" || libraryName == "exit" || libraryName == "quit") {
            std::cout << "\n Программа завершена." << std::endl;
            break;
        }
        // пишем хочет ли юзер чтото ввести
        if (libraryName.empty()) {
            std::cout << " Пожалуйста, введите название библиотеки." << std::endl;
            continue;
        }

        // Поиск уязвимости для написанной библиотеки
        std::vector<CVE> found = findCVEs(cveDatabase, libraryName);

        // Ввыводим результаты поиска
        std::cout << "\nРезультаты поиска для библиотеки: \"" << libraryName << "\"" << std::endl;
        printResults(found);
    }
    // Закрытие программы
    std::cout << "\nНажмите Enter для закрытия окна...";
    std::cin.get();
    return 0;
}