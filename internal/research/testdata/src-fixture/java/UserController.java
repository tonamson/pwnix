package fixture;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;

public class UserController {
    private int count = 0;

    @GetMapping("/users/{id}")
    public String getUser(String id) {
        return "user:" + id;
    }

    @RequestMapping(value = "/admin/users", method = RequestMethod.POST)
    @PreAuthorize("hasRole('ADMIN')")
    public String createUser(String name) {
        return Runtime.getRuntime().exec("echo " + name).toString();
    }
}
